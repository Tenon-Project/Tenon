"""WebSocket 后端不可用时的关闭码兼容性测试。

验证认证存储故障或认证状态异常时，consumer 使用与 Daphne 协议兼容的
关闭码下发关闭帧，避免出现协议层不支持的关闭行为。
"""
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from daphne.ws_protocol import WebSocketProtocol
import pytest

from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
from src.middleware import JWTWebSocketMiddleware


@pytest.mark.asyncio
async def test_authentication_store_outage_emits_a_daphne_compatible_close(monkeypatch):
    """认证存储不可用时应返回刷新失败并下发 4013 关闭帧。"""
    monkeypatch.setattr(JWTWebSocketMiddleware, 'refresh_websocket_authentication', AsyncMock(return_value='unavailable'))
    protocol = WebSocketProtocol()
    protocol.sendCloseFrame = Mock()

    async def close(code):
        """把关闭码透传给 Daphne 协议对象。"""
        protocol.serverClose(code)

    consumer = SimpleNamespace(scope={}, close=close)
    assert await AsyncBaseConsumer.refresh_authentication(consumer) is False
    protocol.sendCloseFrame.assert_called_once_with(code=4013, reasonUtf8=None, isReply=False)


@pytest.mark.asyncio
@pytest.mark.parametrize('state,expected', [('unavailable', 4013), ('disabled', 4003), ('invalid', 4001)])
async def test_browser_consumer_auth_failures_use_daphne_compatible_close_codes(monkeypatch, state, expected):
    """各类认证失败状态都应映射到 Daphne 兼容的关闭码。"""
    monkeypatch.setattr(JWTWebSocketMiddleware, 'refresh_websocket_authentication', AsyncMock(return_value=state))
    protocol = WebSocketProtocol()
    protocol.sendCloseFrame = Mock()

    async def close(code):
        """把关闭码透传给 Daphne 协议对象。"""
        protocol.serverClose(code)

    class _TestConsumer(AsyncBaseConsumer):
        """用于验证关闭码映射的最小 consumer 实现。"""

        async def connect(self):
            """连接回调占位实现。"""
            pass

        async def disconnect(self, close_code):
            """断开回调占位实现。"""
            pass

    consumer = _TestConsumer()
    consumer.scope = {}
    consumer.close = close
    assert await consumer.refresh_authentication() is False
    protocol.sendCloseFrame.assert_called_once_with(code=expected, reasonUtf8=None, isReply=False)
