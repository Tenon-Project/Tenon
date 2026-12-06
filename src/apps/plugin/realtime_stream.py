"""插件实时流 WebSocket Consumer + SSE view。

WS 端点：``/api/plugins/<plugin_id>/streams/<path:stream_id_local>``
SSE 端点：``/api/plugins/<plugin_id>/streams/<path:stream_id_local>/sse``

两者都强制：
- 通过路径绑定的一次性 ``ws_ticket``（``util.ticketUtils.consume_ws_ticket``）。
- ticket 内绑定的 ``plugin_id`` + ``stream_id`` 必须与 URL 路径一致。
- ticket 仅在签发时校验过 owner，浏览器订阅时不再做权限判定（已是单次使用）。

WS Consumer 不解析任何客户端消息体（流是单向的）。
"""
from __future__ import annotations

import json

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
from src.util.logger import Log
from src.util.ticketUtils import consume_ws_ticket


_PLUGIN_STREAM_PREFIX = "plugin/"


def _full_stream_id(plugin_id: str, local: str) -> str:
    return f"{_PLUGIN_STREAM_PREFIX}{plugin_id}/{local}"


class PluginStreamConsumer(AsyncWebsocketConsumer):
    """单向流 Consumer：把 channels group 事件转发给浏览器，不接受客户端业务消息。"""

    _plugin_id: str = ""
    _stream_id: str = ""
    _group_name: str = ""

    async def connect(self) -> None:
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
        group_name = self._group_name
        if group_name:
            try:
                await self.channel_layer.group_discard(group_name, self.channel_name)
            except Exception as exc:  # pragma: no cover
                Log.warning(f"[PluginStream] group_discard failed: {exc}")

    async def receive(self, text_data=None, bytes_data=None):
        # 单向流：忽略客户端发来的任何内容。
        return None

    async def plugin_stream_event(self, event: dict) -> None:
        """channels group 事件 → 浏览器单向转发。"""
        payload = event.get("payload") or {}
        try:
            await self.send(text_data=json.dumps(payload))
        except Exception as exc:  # pragma: no cover
            Log.warning(f"[PluginStream] forward failed: {exc}")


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
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        channel = stream_id_to_channels_group(stream_id)
        # ``django_eventstream.views.events`` 接受 ``view_kwargs``-shaped 关键字参数：
        # ``channels=[...]`` 直接指定订阅频道，避免依赖 ChannelManager。
        view = django_eventstream.views.events
        return view(request, channels=[channel])


# 兼容旧引用 — 新代码应使用 PluginStreamSSEView.as_view()
plugin_stream_sse_view = PluginStreamSSEView.as_view()


__all__ = [
    "PluginStreamConsumer",
    "PluginStreamSSEView",
    "plugin_stream_sse_view",
]
