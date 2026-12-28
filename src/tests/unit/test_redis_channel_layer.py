"""验证 Redis channel layer 对超时错误的重试行为。"""

from unittest.mock import AsyncMock

import pytest
from channels_redis.core import RedisChannelLayer
from redis.exceptions import TimeoutError

from Tenon.redis_channel_layer import RetryingRedisChannelLayer


@pytest.mark.asyncio
async def test_receive_retries_redis_timeout(monkeypatch):
    """receive 遇 Redis 超时后按退避重试并最终拿到消息。"""
    message = {"type": "guard.update"}
    receive = AsyncMock(side_effect=[TimeoutError(), message])
    sleep = AsyncMock()
    monkeypatch.setattr(RedisChannelLayer, "receive", receive)
    monkeypatch.setattr("Tenon.redis_channel_layer.asyncio.sleep", sleep)

    assert await RetryingRedisChannelLayer().receive("guard-channel") == message
    assert receive.await_count == 2
    sleep.assert_awaited_once_with(0.25)
