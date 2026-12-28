"""本地 E2E 的 ASGI 访问控制包装，仅放行回环地址。"""
from ipaddress import ip_address

class LocalOnlyApplication:
    """把任意 ASGI 应用限制为仅接受本机回环连接的包装器。"""

    def __init__(self, application):
        """初始化访问控制包装器。

        Args:
            application: 被包装的底层 ASGI 应用。
        """
        self.application = application

    async def __call__(self, scope, receive, send):
        """校验来源为回环地址后再委派给底层应用。

        Args:
            scope: ASGI 连接作用域。
            receive: ASGI 接收协程。
            send: ASGI 发送协程。

        非回环来源的 WebSocket 连接以 4403 关闭，HTTP 请求返回 403。
        """
        client = scope.get('client')
        try:
            allowed = isinstance(client, (tuple, list)) and ip_address(client[0]).is_loopback
        except (ValueError, IndexError, TypeError):
            allowed = False
        if not allowed:
            if scope['type'] == 'websocket':
                await send({'type': 'websocket.close', 'code': 4403})
            else:
                await send({'type': 'http.response.start', 'status': 403, 'headers': []})
                await send({'type': 'http.response.body', 'body': b''})
            return
        await self.application(scope, receive, send)
