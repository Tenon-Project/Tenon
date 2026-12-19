from __future__ import annotations

from urllib.parse import parse_qs

from asgiref.sync import sync_to_async

from src.util.sse_stream import serve_sse_asgi


class NativeSSEHttpRouter:
    """Route ticket-authenticated SSE endpoints to native ASGI streaming."""

    def __init__(self, fallback_app):
        self.fallback_app = fallback_app

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            return await self.fallback_app(scope, receive, send)

        path = scope.get("path") or ""
        channel = await self._resolve_channel(path, scope.get("query_string") or b"")
        if channel is None:
            return await self.fallback_app(scope, receive, send)
        if not channel:
            return await self._text_response(send, 403, "invalid ws_ticket")

        return await serve_sse_asgi(scope, receive, send, channel)

    async def _resolve_channel(self, path: str, query_string: bytes) -> str | None:
        query = parse_qs(query_string.decode("utf-8", errors="ignore"))
        ticket = (query.get("ws_ticket") or [""])[0]

        from src.apps.dashboard.event_stream import (
            DASHBOARD_STREAM_CHANNEL,
            DASHBOARD_STREAM_PATH,
            DASHBOARD_STREAM_PURPOSE,
        )
        from src.apps.message.event_stream import (
            MESSAGE_STREAM_PATH,
            MESSAGE_STREAM_PURPOSE,
            message_stream_channel,
        )
        from src.apps.container_image.event_stream import (
            CONTAINER_IMAGE_TASK_STREAM_CHANNEL,
            CONTAINER_IMAGE_TASK_STREAM_PATH,
            CONTAINER_IMAGE_TASK_STREAM_PURPOSE,
        )
        from src.apps.node_manager.install.event_stream import (
            authorized_install_channel,
            NODE_INSTALL_TASK_STREAM_PATH,
            NODE_INSTALL_TASK_STREAM_PURPOSE,
        )
        from src.apps.screen.sse import (
            SCREEN_STREAM_CHANNEL,
            SCREEN_STREAM_PATH,
            SCREEN_STREAM_PURPOSE,
        )

        if path == MESSAGE_STREAM_PATH:
            payload = await self._consume_ticket(
                ticket,
                expected_path=MESSAGE_STREAM_PATH,
                expected_purpose=MESSAGE_STREAM_PURPOSE,
            )
            try:
                user_id = int((payload or {}).get("user_id") or 0)
            except (TypeError, ValueError):
                user_id = 0
            return message_stream_channel(user_id) if user_id > 0 else ""

        if path == CONTAINER_IMAGE_TASK_STREAM_PATH:
            payload = await self._consume_ticket(
                ticket,
                expected_path=CONTAINER_IMAGE_TASK_STREAM_PATH,
                expected_purpose=CONTAINER_IMAGE_TASK_STREAM_PURPOSE,
            )
            return CONTAINER_IMAGE_TASK_STREAM_CHANNEL if payload else ""

        if path == NODE_INSTALL_TASK_STREAM_PATH:
            payload = await self._consume_ticket(
                ticket,
                expected_path=NODE_INSTALL_TASK_STREAM_PATH,
                expected_purpose=NODE_INSTALL_TASK_STREAM_PURPOSE,
            )
            return await sync_to_async(authorized_install_channel, thread_sensitive=True)(
                payload, (query.get("node_uuid") or [""])[0]
            )

        if path == DASHBOARD_STREAM_PATH:
            if not ticket:
                return None
            payload = await self._consume_ticket(
                ticket,
                expected_path=DASHBOARD_STREAM_PATH,
                expected_purpose=DASHBOARD_STREAM_PURPOSE,
            )
            return DASHBOARD_STREAM_CHANNEL if payload else ""

        if path == SCREEN_STREAM_PATH:
            if not ticket:
                return None
            payload = await self._consume_ticket(
                ticket,
                expected_path=SCREEN_STREAM_PATH,
                expected_purpose=SCREEN_STREAM_PURPOSE,
            )
            return SCREEN_STREAM_CHANNEL if payload else ""

        return None
    @staticmethod
    async def _consume_ticket(ticket: str, *, expected_path: str, expected_purpose: str):
        if not ticket:
            return None
        from src.util.ticketUtils import consume_ws_ticket

        return await sync_to_async(consume_ws_ticket, thread_sensitive=True)(
            ticket,
            expected_path=expected_path,
            expected_purpose=expected_purpose,
        )

    @staticmethod
    async def _text_response(send, status: int, body: str) -> None:
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"text/plain; charset=utf-8")],
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": body.encode("utf-8"),
                "more_body": False,
            }
        )
