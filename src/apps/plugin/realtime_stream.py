"""插件实时流 WebSocket Consumer + SSE view。

WS 端点：``/api/plugins/<plugin_id>/streams/<path:stream_id_local>``
SSE 端点：``/api/plugins/<plugin_id>/streams/<path:stream_id_local>/sse``

两者都强制：
- 通过路径绑定的一次性 ``ws_ticket``（``util.ticketUtils.consume_ws_ticket``）。
- ticket 内绑定的 ``plugin_id`` + ``stream_id`` 必须与 URL 路径一致。
- 普通流按票据授权；声明受保护的流在订阅及每个 SSE 批次重新核验。

WS Consumer 不解析任何客户端消息体（流是单向的）。
"""
from __future__ import annotations

from src.plugin_sdk.optional_member import has_optional_member
import json
from asgiref.sync import sync_to_async

from channels.generic.websocket import AsyncWebsocketConsumer
from django.http import (
    HttpRequest,
    HttpResponse,
    HttpResponseForbidden,
    HttpResponseNotFound,
)
from django.views import View

from src.apps.plugin.core.realtime_stream_adapter import (
    RealtimeStreamPortAdapter,
    SSE_PURPOSE,
    WS_PURPOSE,
    stream_id_to_channels_group,
    stream_sse_path,
    stream_ws_path,
)
from src.apps.plugin.core.realtime_stream_authorization import (
    current_declared_stream_match, authorize_declared_stream, declared_stream_policy_fingerprint,
)
from src.apps.plugin.core.realtime_stream_policy import StreamPolicyError
from src.util.logger import Log
from src.util.ticketUtils import consume_ws_ticket


_PLUGIN_STREAM_PREFIX = "plugin/"


def _full_stream_id(plugin_id: str, local: str) -> str:
    """拼接插件标识与本地流名，生成完整流 ID。"""
    return f"{_PLUGIN_STREAM_PREFIX}{plugin_id}/{local}"


class PluginStreamConsumer(AsyncWebsocketConsumer):
    """单向流 Consumer：把 channels group 事件转发给浏览器，不接受客户端业务消息。"""

    _plugin_id: str = ""
    _stream_id: str = ""
    _group_name: str = ""

    async def connect(self) -> None:
        """WebSocket 连接处理：校验票据、路径绑定与流注册后加入 channels group。

        关闭码约定：4001 未认证或非 ws_ticket 会话；4003 节点连接或用途不符；
        4400 路径参数缺失；4403 票据或流策略不匹配；4404 流未注册。
        """
        self._plugin_id = ""
        self._stream_id = ""
        self._group_name = ""
        scope = self.scope
        # JWTAuthMiddleware 已经 consume 并校验过 ticket（含 path 绑定）。
        if scope.get("is_node"):
            await self.close(code=4003)
            return
        if not scope.get("user_id"):
            await self.close(code=4001)
            return
        payload = scope.get("jwt_payload")
        if payload is None or payload.token_type != "ws_ticket":
            # 必须是 ws_ticket 派生的会话；access token Bearer 不允许订阅插件流，
            # 这一方面阻止节点直接订阅，另一方面避免长生命周期 token 重放。
            await self.close(code=4001)
            return

        ticket_payload = scope.get("ws_ticket_payload") or {}
        ticket_purpose = str(ticket_payload.get("purpose") or "")
        if ticket_purpose != WS_PURPOSE:
            await self.close(code=4003)
            return

        route_kwargs = (scope.get("url_route") or {}).get("kwargs") or {}
        plugin_id = str(route_kwargs.get("plugin_id") or "").strip()
        local = str(route_kwargs.get("stream_id_local") or "").strip()
        if not plugin_id or not local:
            await self.close(code=4400)
            return
        try:
            declared_policy = await sync_to_async(current_declared_stream_match, thread_sensitive=True)(plugin_id, local)
        except StreamPolicyError:
            await self.close(code=4403)
            return
        if (declared_policy is not None or "stream_policy_fingerprint" in ticket_payload
                or "workspace_binding" in ticket_payload):
            await self.close(code=4403)
            return
        stream_id = _full_stream_id(plugin_id, local)

        ticket_plugin_id = str(ticket_payload.get("plugin_id") or "")
        ticket_stream_id = str(ticket_payload.get("stream_id") or "")
        if ticket_plugin_id != plugin_id or ticket_stream_id != stream_id:
            await self.close(code=4403)
            return

        adapter = RealtimeStreamPortAdapter()
        if not adapter._registered(stream_id):
            await self.close(code=4404)
            return

        del ticket_payload

        self._plugin_id = plugin_id
        self._stream_id = stream_id
        self._group_name = stream_id_to_channels_group(stream_id)

        await self.channel_layer.group_add(self._group_name, self.channel_name)
        await self.accept()
        Log.debug(
            f"[PluginStream] subscribe plugin={plugin_id} stream={stream_id} "
            f"user={scope.get('user_id')}"
        )

    async def disconnect(self, close_code: int) -> None:
        """离开 channels group，释放流订阅资源。"""
        group_name = self._group_name
        if group_name:
            try:
                await self.channel_layer.group_discard(group_name, self.channel_name)
            except Exception as exc:  # pragma: no cover
                Log.warning(f"[PluginStream] group_discard failed: {exc}")

    async def receive(self, text_data=None, bytes_data=None):
        """单向流：忽略客户端发来的任何内容。"""
        # 单向流：忽略客户端发来的任何内容。
        return None

    async def plugin_stream_event(self, event: dict) -> None:
        """channels group 事件 → 浏览器单向转发。"""
        payload = event.get("payload") or {}
        try:
            await self.send(text_data=json.dumps(payload))
        except Exception as exc:  # pragma: no cover
            Log.warning(f"[PluginStream] forward failed: {exc}")



def _guard_stream_response(response, *, authorize):
    """对每个输出批次重新核验访问权限；空闲心跳同样重新检查。"""
    if not response.streaming:
        return HttpResponseForbidden("protected stream requires a locally guarded stream")
    authorized = authorize
    upstream = response.streaming_content
    original = response._iterator
    if response.is_async:
        async def guarded():
            """异步批次守卫：逐块重新核验权限，失权或流结束时关闭上游迭代器。"""
            try:
                async for chunk in upstream:
                    if not await sync_to_async(authorized, thread_sensitive=True)():
                        break
                    yield chunk
            finally:
                try:
                    if has_optional_member(upstream, lambda member: member.aclose):
                        await upstream.aclose()
                finally:
                    if original is not upstream and has_optional_member(original, lambda member: member.aclose):
                        await original.aclose()
        response.streaming_content = guarded()
    else:
        def guarded():
            """同步批次守卫：逐块重新核验权限，失权或流结束时关闭上游迭代器。"""
            try:
                for chunk in upstream:
                    if not authorized():
                        break
                    yield chunk
            finally:
                try:
                    if has_optional_member(upstream, lambda member: member.close):
                        upstream.close()
                finally:
                    if original is not upstream and has_optional_member(original, lambda member: member.close):
                        original.close()
        response.streaming_content = guarded()
    return response


class PluginStreamSSEView(View):
    """SSE 端点：消费一次性 ws_ticket，再代理到 django-eventstream。

    与 WS 等价：ticket 必须路径绑定到此 URL 且 purpose=``plugin_stream_sse``。
    """

    def get(
        self,
        request: HttpRequest,
        plugin_id: str,
        stream_id_local: str,
    ) -> HttpResponse:
        """SSE 请求处理：消费一次性票据、校验流与策略绑定后代理到 django-eventstream。

        Args:
            request: HTTP 请求。
            plugin_id: 路径中的插件标识。
            stream_id_local: 路径中的本地流名。

        Returns:
            SSE 流式响应；票据、策略或注册校验失败时返回 403/404 错误响应。
        """
        plugin_id = (plugin_id or "").strip()
        stream_id_local = (stream_id_local or "").strip()
        if not plugin_id or not stream_id_local:
            return HttpResponseNotFound("stream not found")

        ticket = request.GET.get("ws_ticket", "")
        if not ticket:
            return HttpResponseForbidden("ws_ticket required")

        stream_id = _full_stream_id(plugin_id, stream_id_local)
        expected_path = stream_sse_path(plugin_id, stream_id)

        payload = consume_ws_ticket(
            ticket,
            expected_path=expected_path,
            expected_purpose=SSE_PURPOSE,
        )
        if not payload:
            return HttpResponseForbidden("invalid ws_ticket")

        if str(payload.get("plugin_id") or "") != plugin_id:
            return HttpResponseForbidden("ticket plugin mismatch")
        if str(payload.get("stream_id") or "") != stream_id:
            return HttpResponseForbidden("ticket stream mismatch")

        adapter = RealtimeStreamPortAdapter()
        if not adapter._registered(stream_id):
            return HttpResponseNotFound("stream not found")

        try:
            declared_policy = current_declared_stream_match(
                plugin_id, stream_id_local, has_binding="workspace_binding" in payload)
        except StreamPolicyError:
            return HttpResponseForbidden("stream policy unavailable")

        if "workspace_binding" in payload and declared_policy is None:
            return HttpResponseForbidden("lease-bound stream policy required")

        if "stream_policy_fingerprint" in payload and (
            declared_policy is None or payload["stream_policy_fingerprint"] != declared_stream_policy_fingerprint(declared_policy)
        ):
            return HttpResponseForbidden("stream policy changed")

        def declared_authorized():
            """重新核验声明策略流的订阅权限（含工作区绑定校验）。"""
            return declared_policy is not None and authorize_declared_stream(
                declared_policy, stream_id_local, payload.get("user_id"),
                has_binding="workspace_binding" in payload, binding=payload.get("workspace_binding"),
            )

        if declared_policy is not None and ("es-meta" in request.GET or not declared_authorized()):
            return HttpResponseForbidden("stream authorization denied")

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        channel = stream_id_to_channels_group(stream_id)
        # ``django_eventstream.views.events`` 接受 ``view_kwargs``-shaped 关键字参数：
        # ``channels=[...]`` 直接指定订阅频道，避免依赖 ChannelManager。
        view = django_eventstream.views.events
        response = view(request, channels=[channel])
        if declared_policy is not None:
            return _guard_stream_response(response, authorize=declared_authorized)
        return response


# 兼容旧引用 — 新代码应使用 PluginStreamSSEView.as_view()
plugin_stream_sse_view = PluginStreamSSEView.as_view()


__all__ = [
    "PluginStreamConsumer",
    "PluginStreamSSEView",
    "plugin_stream_sse_view",
]
