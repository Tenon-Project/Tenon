from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock

from daphne.ws_protocol import WebSocketProtocol
import pytest

from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
from src.middleware import JWTWebSocketMiddleware


@pytest.mark.asyncio
async def test_authentication_store_outage_emits_a_daphne_compatible_close(monkeypatch):
    monkeypatch.setattr(JWTWebSocketMiddleware, 'refresh_websocket_authentication', AsyncMock(return_value='unavailable'))
    protocol = WebSocketProtocol()
    protocol.sendCloseFrame = Mock()

    async def close(code):
        protocol.serverClose(code)

    consumer = SimpleNamespace(scope={}, close=close)
    assert await AsyncBaseConsumer.refresh_authentication(consumer) is False
    protocol.sendCloseFrame.assert_called_once_with(code=4013, reasonUtf8=None, isReply=False)


@pytest.mark.asyncio
@pytest.mark.parametrize('state,expected', [('unavailable', 4013), ('disabled', 4003), ('invalid', 4001)])
async def test_browser_consumer_auth_failures_use_daphne_compatible_close_codes(monkeypatch, state, expected):
    monkeypatch.setattr(JWTWebSocketMiddleware, 'refresh_websocket_authentication', AsyncMock(return_value=state))
    protocol = WebSocketProtocol()
    protocol.sendCloseFrame = Mock()

    async def close(code):
        protocol.serverClose(code)

    class _TestConsumer(AsyncBaseConsumer):
        async def connect(self):
            pass

        async def disconnect(self, close_code):
            pass

    consumer = _TestConsumer()
    consumer.scope = {}
    consumer.close = close
    assert await consumer.refresh_authentication() is False
    protocol.sendCloseFrame.assert_called_once_with(code=expected, reasonUtf8=None, isReply=False)
