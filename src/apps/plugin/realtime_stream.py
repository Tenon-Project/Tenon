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
import re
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
        if _workspace_telemetry_stream(plugin_id, local) or (
            plugin_id == "training-core" and _match_training_core_telemetry(local) is not None
        ):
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


_UUID_PATTERN = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_TRAINING_TELEMETRY = re.compile(rf"jobs/({_UUID_PATTERN})/telemetry")
_TRAINING_EXPERIMENT_TELEMETRY = re.compile(rf"experiments/({_UUID_PATTERN})/telemetry")
_TRAINING_PROJECT_TELEMETRY = re.compile(rf"projects/({_UUID_PATTERN})/telemetry")
_TRAINING_PROJECTS_LIST_TELEMETRY = re.compile(r"users/([1-9][0-9]*)/projects-telemetry")


def _match_training_core_telemetry(local: str) -> tuple[str, dict[str, object]] | None:
    match = _TRAINING_TELEMETRY.fullmatch(local)
    if match:
        return ("training.job.telemetry.authorized", {"job_id": match.group(1)})
    match = _TRAINING_EXPERIMENT_TELEMETRY.fullmatch(local)
    if match:
        return ("training.experiment.telemetry.authorized", {"experiment_id": match.group(1)})
    match = _TRAINING_PROJECT_TELEMETRY.fullmatch(local)
    if match:
        return ("training.project.telemetry.authorized", {"project_id": match.group(1)})
    match = _TRAINING_PROJECTS_LIST_TELEMETRY.fullmatch(local)
    if match:
        return ("training.projects.telemetry.authorized", {"user_id": int(match.group(1))})
    return None


def _workspace_telemetry_stream(plugin_id: str, local: str) -> bool:
    return plugin_id == "training-workspace" and local == "admin/workspaces/telemetry"


def _workspace_telemetry_authorized(user_id: int) -> bool:
    """Global invalidation stream: check the current host principal, not a ticket flag."""
    if type(user_id) is not int or user_id <= 0:
        return False
    try:
        from src.apps.core.authz.service import default_authorization_service as authz
        from src.apps.user_manager.models import User
        user = User.objects.filter(pk=user_id, disable=False).first()
        return bool(user is not None and authz.is_superuser(user)
                    and authz.check_user_permission(user, "plugin.manage"))
    except Exception:
        return False


def _training_core_telemetry_authorized(user_id: int, api_name: str, api_kwargs: dict[str, object]) -> bool:
    if type(user_id) is not int or user_id <= 0:
        return False
    try:
        from src.apps.plugin.core.invocation import create_invocation_context, InvocationContextManager
        from src.apps.plugin.core.manager import plugin_manager
        context = create_invocation_context(
            caller_plugin_id="system",
            target_plugin_id="training-core",
            capability="plugin.api",
            callable_name=api_name,
            actor_user_id=user_id,
        )
        with InvocationContextManager(context):
            outcome = plugin_manager.registry.call_plugin_api(
                "system", "training-core", api_name, **api_kwargs
            )
        return type(outcome) is dict and outcome == {"allowed": True}
    except Exception:
        return False


def _telemetry_authorized(user_id: int, job_id: str) -> bool:
    return _training_core_telemetry_authorized(user_id, "training.job.telemetry.authorized", {"job_id": job_id})


def _guard_telemetry_response(response, *, user_id: int, job_id: str | None = None, authorize=None):
    """Authorize each emitted batch; idle keepalive also rechecks access."""
    if not response.streaming:
        return HttpResponseForbidden("telemetry requires a locally guarded stream")
    if authorize is not None:
        authorized = authorize
    else:
        def authorized() -> bool:
            if job_id is None:
                return _workspace_telemetry_authorized(user_id)
            return _telemetry_authorized(user_id, job_id)
    upstream = response.streaming_content
    original = response._iterator
    if response.is_async:
        async def guarded():
            try:
                async for chunk in upstream:
                    if not await sync_to_async(authorized, thread_sensitive=True)():
                        break
                    yield chunk
            finally:
                try:
                    if hasattr(upstream, "aclose"):
                        await upstream.aclose()
                finally:
                    if original is not upstream and hasattr(original, "aclose"):
                        await original.aclose()
        response.streaming_content = guarded()
    else:
        def guarded():
            try:
                for chunk in upstream:
                    if not authorized():
                        break
                    yield chunk
            finally:
                try:
                    if hasattr(upstream, "close"):
                        upstream.close()
                finally:
                    if original is not upstream and hasattr(original, "close"):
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

        training_telemetry = _match_training_core_telemetry(stream_id_local) if plugin_id == "training-core" else None
        if training_telemetry:
            api_name, api_kwargs = training_telemetry
            if request.GET.get("es-meta") or not _training_core_telemetry_authorized(payload.get("user_id"), api_name, api_kwargs):
                return HttpResponseForbidden("telemetry access denied")

        workspace_telemetry = _workspace_telemetry_stream(plugin_id, stream_id_local)
        if workspace_telemetry and (request.GET.get("es-meta") or not _workspace_telemetry_authorized(payload.get("user_id"))):
            return HttpResponseForbidden("telemetry access denied")

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        channel = stream_id_to_channels_group(stream_id)
        # ``django_eventstream.views.events`` 接受 ``view_kwargs``-shaped 关键字参数：
        # ``channels=[...]`` 直接指定订阅频道，避免依赖 ChannelManager。
        view = django_eventstream.views.events
        response = view(request, channels=[channel])
        if training_telemetry:
            api_name, api_kwargs = training_telemetry
            uid = payload["user_id"]
            return _guard_telemetry_response(
                response,
                user_id=uid,
                authorize=lambda: _training_core_telemetry_authorized(uid, api_name, api_kwargs),
            )
        if workspace_telemetry:
            return _guard_telemetry_response(response, user_id=payload["user_id"])
        return response


# 兼容旧引用 — 新代码应使用 PluginStreamSSEView.as_view()
plugin_stream_sse_view = PluginStreamSSEView.as_view()


__all__ = [
    "PluginStreamConsumer",
    "PluginStreamSSEView",
    "plugin_stream_sse_view",
]
