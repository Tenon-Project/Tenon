from __future__ import annotations

import asyncio

from channels_redis.core import RedisChannelLayer
from redis.exceptions import TimeoutError as RedisTimeoutError


class RetryingRedisChannelLayer(RedisChannelLayer):
    """在瞬时超时时自动指数退避重试 ``receive`` 的 Redis 频道层。"""

    async def receive(self, channel):
        """从指定频道接收消息，遇到 Redis 超时时按指数退避重试。

        Args:
            channel: 待监听的频道名称。

        Returns:
            解码后的频道消息载荷。
        """
        delay = 0.25
        while True:
            try:
                return await super().receive(channel)
            except RedisTimeoutError:
                await asyncio.sleep(delay)
                delay = min(delay * 2, 5)
