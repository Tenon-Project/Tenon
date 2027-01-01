from __future__ import annotations

from urllib.parse import parse_qs

from src.apps.performance.realtime_io import RealtimeBusy, sse_lookup

from src.util.sse_stream import serve_sse_asgi


class NativeSSEHttpRouter:
    """将带票据认证的 SSE 端点分流到原生 ASGI 流式处理。"""

    def __init__(self, fallback_app):
        """使用下游 ASGI 兜底应用初始化路由器。

        Args:
            fallback_app: 处理非匹配或无票据请求的 ASGI 可调用对象。
        """
        self.fallback_app = fallback_app

    async def __call__(self, scope, receive, send):
        """将持票 SSE 请求分发至原生流式响应，其余请求透传给兜底应用。

        Args:
            scope: ASGI 连接作用域字典。
            receive: 接收 ASGI 事件的异步可调用对象。
            send: 发送 ASGI 事件的异步可调用对象。

        Returns:
            ``serve_sse_asgi``、``_text_response`` 或 ``fallback_app`` 的 await 结果。
        """
        if scope.get("type") != "http":
            return await self.fallback_app(scope, receive, send)

        path = scope.get("path") or ""
        try:
            channel = await self._resolve_channel(path, scope.get("query_string") or b"")
        except RealtimeBusy:
            return await self._text_response(send, 503, "service unavailable")
        if channel is None:
            return await self.fallback_app(scope, receive, send)
        if not channel:
            return await self._text_response(send, 403, "invalid ws_ticket")

        return await serve_sse_asgi(scope, receive, send, channel)

    async def _resolve_channel(self, path: str, query_string: bytes) -> str | None:
        """根据请求路径和查询串解析已授权的 SSE 频道。

        Args:
            path: HTTP 请求路径。
            query_string: 原始 UTF-8 查询字符串字节串。

        Returns:
            已授权的频道名；必需票据无效时返回 ``""``；无需拦截时返回 ``None``。
        """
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
        from src.apps.plugin.services.runtime_events import (
            PLUGIN_RUNTIME_BROADCAST_CHANNEL,
            PLUGIN_RUNTIME_STREAM_PATH,
            PLUGIN_RUNTIME_STREAM_PURPOSE,
            plugin_runtime_user_channel,
        )

        if path == PLUGIN_RUNTIME_STREAM_PATH:
            payload = await self._consume_ticket(
                ticket,
                expected_path=PLUGIN_RUNTIME_STREAM_PATH,
                expected_purpose=PLUGIN_RUNTIME_STREAM_PURPOSE,
            )
            try:
                user_id = int((payload or {}).get("user_id") or 0)
            except (TypeError, ValueError):
                user_id = 0
            if user_id <= 0:
                return ""
            return (PLUGIN_RUNTIME_BROADCAST_CHANNEL, plugin_runtime_user_channel(user_id))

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
            return await sse_lookup(authorized_install_channel)(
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
        """在线程敏感执行器中核销一次性 WebSocket/SSE 票据。

        Args:
            ticket: 查询参数中的原始票据字符串。
            expected_path: 票据绑定的预期端点路径。
            expected_purpose: 票据绑定的预期用途声明。

        Returns:
            解码后的票据载荷字典；缺失或无效时返回 ``None``。
        """
        if not ticket:
            return None
        from src.util.ticketUtils import consume_ws_ticket

        return await sse_lookup(consume_ws_ticket)(
            ticket,
            expected_path=expected_path,
            expected_purpose=expected_purpose,
        )

    @staticmethod
    async def _text_response(send, status: int, body: str) -> None:
        """直接通过 ASGI 发送 UTF-8 纯文本 HTTP 响应。

        Args:
            send: ASGI 发送可调用对象。
            status: HTTP 状态码。
            body: 纯文本响应体。
        """
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [(b"content-type", b"text/plain; charset=utf-8")]
                + ([(b"retry-after", b"5")] if status == 503 else []),
            }
        )
        await send(
            {
                "type": "http.response.body",
                "body": body.encode("utf-8"),
                "more_body": False,
            }
        )
