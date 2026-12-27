"""节点系统日志跟踪的 SSE 事件发布与流式视图。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.apps.node_manager.models import NodeLogFollowSession
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket


NODE_LOG_FOLLOW_STREAM_EVENT = "node.system_log.follow"
NODE_LOG_FOLLOW_STREAM_PURPOSE = "node_system_log_follow"


def stream_path(follow_id: str) -> str:
    """返回指定跟踪 ID 的 SSE 流路径。"""
    return f"/api/nodes/system-logs/follows/{follow_id}/sse"


def stream_channel(follow_id: str) -> str:
    """返回指定跟踪 ID 的 Channels 通道名。"""
    return f"node-log-follow-{follow_id}"


def publish_follow_event(follow_id: str, event: str, data: dict[str, object]) -> None:
    """向对应 SSE 通道发布一条日志跟踪事件。"""
    publish_compatible_sse_event(stream_channel(follow_id), NODE_LOG_FOLLOW_STREAM_EVENT, {"follow_id": follow_id, "event": event, **data})


class NodeLogFollowStreamSSEView(View):
    """节点系统日志跟踪的 SSE 流式视图。"""

    def get(self, request: HttpRequest, follow_id) -> HttpResponse:
        """校验 ws_ticket 与归属后，以 SSE 推送日志跟踪事件。"""
        path = stream_path(str(follow_id))
        ticket_payload = consume_ws_ticket(request.GET.get("ws_ticket", ""), expected_path=path, expected_purpose=NODE_LOG_FOLLOW_STREAM_PURPOSE)
        if not ticket_payload or str(ticket_payload.get("session_id") or "") != str(follow_id):
            return HttpResponseForbidden("invalid ws_ticket")
        session = NodeLogFollowSession.objects.filter(follow_id=follow_id, requested_by_id=ticket_payload.get("user_id")).first()
        if session is None:
            return HttpResponseNotFound("log follow session not found")
        if not supports_grip_response(request):
            return streaming_sse_response(stream_channel(str(follow_id)), request=request)
        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")
        return django_eventstream.views.events(request, channels=[stream_channel(str(follow_id))])
