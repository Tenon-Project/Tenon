"""ASGI lifecycle adapter for durable audit delivery.

No threads are started while the ASGI module is imported or preloaded by a
pre-fork server. Daphne without lifespan starts on the first connection
(including readiness/health); lifespan-aware servers start before traffic.
"""
from __future__ import annotations

import asyncio

from src.apps.audit.services.delivery import start_if_enabled, stop_if_running


class AuditDeliveryASGI:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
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
