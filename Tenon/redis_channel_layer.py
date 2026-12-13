from __future__ import annotations

import asyncio

from channels_redis.core import RedisChannelLayer
from redis.exceptions import TimeoutError as RedisTimeoutError


class RetryingRedisChannelLayer(RedisChannelLayer):
    async def receive(self, channel):
        delay = 0.25
        while True:
            try:
                return await super().receive(channel)
            except RedisTimeoutError:
                await asyncio.sleep(delay)
                delay = min(delay * 2, 5)
