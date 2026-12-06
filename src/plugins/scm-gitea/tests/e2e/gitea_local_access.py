from ipaddress import ip_address

class LocalOnlyApplication:
    def __init__(self, application):
        self.application = application

    async def __call__(self, scope, receive, send):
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
