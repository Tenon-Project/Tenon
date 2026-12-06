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
    return f"{MESSAGE_STREAM_CHANNEL_PREFIX}-{int(user_id)}"


def publish_message_notify_event(user_id: int | str, event_type: str, unread_count: int) -> None:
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
    transaction.on_commit(lambda: publish_message_notify_event(user_id, event_type, unread_count))


class MessageNotificationStreamSSEView(View):
    """站内信通知 SSE 订阅端点。"""

    def get(self, request: HttpRequest) -> HttpResponse:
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
