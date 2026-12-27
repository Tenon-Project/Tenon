from __future__ import annotations

from django.db import transaction
from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.util.logger import Log
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket


MESSAGE_STREAM_CHANNEL_PREFIX = "message-user"
MESSAGE_STREAM_EVENT = "message.notify"
MESSAGE_STREAM_PATH = "/api/messages/stream/sse"
MESSAGE_STREAM_PURPOSE = "message_stream"


def message_stream_channel(user_id: int | str) -> str:
    """构造指定用户的消息通知 SSE 频道名称。

    Args:
        user_id: 用户标识。

    Returns:
        形如 ``message-user-<id>`` 的频道字符串。
    """
    return f"{MESSAGE_STREAM_CHANNEL_PREFIX}-{int(user_id)}"


def publish_message_notify_event(user_id: int | str, event_type: str, unread_count: int) -> None:
    """向用户对应的 SSE 频道发布通知变更事件。

    Args:
        user_id: 目标用户标识。
        event_type: 通知事件类型字符串。
        unread_count: 用户当前的最新未读消息数量。
    """
    publish_compatible_sse_event(
        message_stream_channel(user_id),
        MESSAGE_STREAM_EVENT,
        {
            "type": event_type,
            "data": int(unread_count),
        },
        logger=Log,
        log_prefix="MessageSSE",
    )


def schedule_message_notify_event(user_id: int | str, event_type: str, unread_count: int) -> None:
    """安排在数据库事务提交后发布 SSE 通知事件。

    Args:
        user_id: 目标用户标识。
        event_type: 通知事件类型字符串。
        unread_count: 用户当前的最新未读消息数量。
    """
    transaction.on_commit(lambda: publish_message_notify_event(user_id, event_type, unread_count))


class MessageNotificationStreamSSEView(View):
    """站内信通知 SSE 订阅端点。"""

    def get(self, request: HttpRequest) -> HttpResponse:
        """校验路径绑定票据并建立 SSE 事件流响应。

        Args:
            request: 携带 ``ws_ticket`` 查询参数的 Django HTTP 请求对象。

        Returns:
            流式 SSE 响应；票据无效或 SSE 后端不可用时返回 403/404。
        """
        ticket = request.GET.get("ws_ticket", "")
        if not ticket:
            return HttpResponseForbidden("ws_ticket required")

        payload = consume_ws_ticket(
            ticket,
            expected_path=MESSAGE_STREAM_PATH,
            expected_purpose=MESSAGE_STREAM_PURPOSE,
        )
        if not payload:
            return HttpResponseForbidden("invalid ws_ticket")

        try:
            user_id = int(payload.get("user_id") or 0)
        except (TypeError, ValueError):
            return HttpResponseForbidden("invalid ws_ticket")
        if user_id <= 0:
            return HttpResponseForbidden("invalid ws_ticket")

        channel = message_stream_channel(user_id)
        if not supports_grip_response(request):
            return streaming_sse_response(channel, request=request)

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        return django_eventstream.views.events(request, channels=[channel])


__all__ = [
    "MESSAGE_STREAM_CHANNEL_PREFIX",
    "MESSAGE_STREAM_EVENT",
    "MESSAGE_STREAM_PATH",
    "MESSAGE_STREAM_PURPOSE",
    "MessageNotificationStreamSSEView",
    "message_stream_channel",
    "publish_message_notify_event",
    "schedule_message_notify_event",
]
