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
@pytest.mark.parametrize('failure,expected', [('connect', 4011), ('receive', 4011), ('identity', 4001), ('legacy-identity', 4001)])
async def test_node_rejections_use_daphne_compatible_close_codes(failure, expected):
    from src.apps.node_manager.node_client import lifecycle
    from src.apps.node_manager.node_client.multi_channel import NodeControlConsumer

    protocol = WebSocketProtocol()
    protocol.sendCloseFrame = Mock()

    async def close(code):
        protocol.serverClose(code)

    consumer = NodeControlConsumer()
    consumer.scope = {}
    consumer.close = close
    if failure == 'connect':
        consumer._connect_impl = AsyncMock(side_effect=RuntimeError('test failure'))
        await consumer.connect()
    elif failure == 'receive':
        consumer.refresh_authentication = AsyncMock(return_value=True)
        consumer._receive_impl = AsyncMock(side_effect=RuntimeError('test failure'))
        await consumer.receive(text_data='{}')
    elif failure == 'identity':
        await consumer._connect_impl()
    else:
        await lifecycle.connect(consumer)
    protocol.sendCloseFrame.assert_called_once_with(code=expected, reasonUtf8=None, isReply=False)
