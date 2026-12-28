"""审计持久投递的 ASGI 生命周期适配器。

导入或预 fork 服务器预加载 ASGI 模块时不启动任何线程。不启用
lifespan 的 Daphne 在首个连接（含就绪/健康检查）时启动；
支持 lifespan 的服务器在流量进入前启动。
"""
from __future__ import annotations

import asyncio

from src.apps.audit.services.delivery import start_if_enabled, stop_if_running


class AuditDeliveryASGI:
    """包装 ASGI 应用，在生命周期钩子中启停审计投递。"""

    def __init__(self, app):
        """保存被包装的下游 ASGI 应用。"""
        self.app = app

    async def __call__(self, scope, receive, send):
        """分发 ASGI 事件：lifespan 走启停钩子，其余透传下游应用。"""
        if scope["type"] != "lifespan":
            start_if_enabled()
            return await self.app(scope, receive, send)
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                start_if_enabled()
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                # A bounded join belongs outside the ASGI event loop.
                await asyncio.to_thread(stop_if_running)
                await send({"type": "lifespan.shutdown.complete"})
                return
