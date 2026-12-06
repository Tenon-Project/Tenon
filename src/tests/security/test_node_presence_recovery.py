"""节点在线状态与命令订阅的丢失恢复边界。"""
from types import SimpleNamespace
from collections.abc import Iterator
from unittest.mock import AsyncMock, patch
from uuid import UUID

from asgiref.sync import async_to_sync
import pytest

from src.apps.node_manager.node_client import runtime
from src.apps.node_manager.node_client import channel_registry
from src.apps.node_manager.protocol import PONG
from src.apps.node_manager.node_client.multi_channel import NodeControlConsumer
from src.util.cache_keys import CHANNEL_NODE_CLIENT


def test_telemetry_cannot_renew_a_stale_control_lease():
    import json
    from src.apps.node_manager.node_client import multi_channel

    consumer = SimpleNamespace(channel_kind='telemetry', _node_client__auth=True, _node_client__closing=False,
        _node_client__node_uuid='a0050000-0000-4000-8000-000000000001',
        _node_client__config=SimpleNamespace(node=SimpleNamespace(timeout=10000)),
        verify_incoming_signatures=False, actions={})
    with patch.object(multi_channel.cache, 'get', return_value='stale-control'), \
            patch.object(multi_channel.cache, 'set') as renew:
        async_to_sync(multi_channel.MultiChannelNodeConsumer._receive_impl)(consumer,
            text_data=json.dumps({'action': 'resume', 'data': {}}))
    renew.assert_not_called()

@pytest.fixture(autouse=True)
def isolated_registry() -> Iterator[None]:
    """每例使用独立的连接注册状态。"""
    with patch.dict(channel_registry._CHANNEL_CONSUMERS, clear=True):
        yield


@pytest.mark.parametrize('payload', [None, {}, {'node_uuid': 'foreign-node'}])
def test_heartbeat_restores_only_its_authenticated_node_group(payload: dict[str, object] | None) -> None:
    """心跳恢复自己连接的命令订阅，不采用载荷中的节点身份。"""
    node_uuid = UUID('a0050000-0000-4000-8000-000000000001')
    sent = AsyncMock()
    consumer = SimpleNamespace(_node_client__node=SimpleNamespace(uuid=node_uuid), channel_name='active-control-channel',
        _node_client__auth=True, _node_client__closing=False, send_action=sent)
    channel_registry.register_channel(str(node_uuid), 'control', consumer)
    layer = SimpleNamespace(group_add=AsyncMock(), group_discard=AsyncMock())
    with patch.object(runtime, 'update_cache_timeout', new_callable=AsyncMock) as update:
        with patch('src.apps.core.realtime.channels_adapter.get_channel_layer', return_value=layer):
            async_to_sync(runtime.handle_heartbeat)(consumer, payload)
    update.assert_awaited_once_with(consumer)
    layer.group_add.assert_awaited_once_with(f'{CHANNEL_NODE_CLIENT}_{node_uuid}', consumer.channel_name)
    layer.group_discard.assert_not_awaited()
    sent.assert_awaited_once_with(PONG)


def test_failed_subscription_is_retried_on_the_next_heartbeat() -> None:
    """协调服务短暂失败不会永久阻断后续心跳的订阅恢复。"""
    consumer = SimpleNamespace(_node_client__node=SimpleNamespace(uuid=UUID('a0050000-0000-4000-8000-000000000001')),
        channel_name='active-control-channel', _node_client__auth=True, _node_client__closing=False, send_action=AsyncMock())
    channel_registry.register_channel(str(consumer._node_client__node.uuid), 'control', consumer)
    layer = SimpleNamespace(group_add=AsyncMock(side_effect=[RuntimeError('coordination unavailable'), None]))
    with patch.object(runtime, 'update_cache_timeout', new_callable=AsyncMock) as update:
        with patch('src.apps.core.realtime.channels_adapter.get_channel_layer', return_value=layer):
            async_to_sync(runtime.handle_heartbeat)(consumer)
            update.assert_not_awaited()
            async_to_sync(runtime.handle_heartbeat)(consumer)
    assert layer.group_add.await_count == 2
    update.assert_awaited_once_with(consumer)


def test_unauthenticated_connection_cannot_restore_a_node_subscription() -> None:
    """失效认证在消息分发前被拒绝，不向任何节点组注册。"""
    consumer = NodeControlConsumer()
    consumer.refresh_authentication = AsyncMock(return_value=False)
    consumer._receive_impl = AsyncMock()
    layer = SimpleNamespace(group_add=AsyncMock())
    with patch('src.apps.core.realtime.channels_adapter.get_channel_layer', return_value=layer):
        async_to_sync(consumer.receive)(text_data='{"action":"node:heartbeat","data":{}}')
    consumer._receive_impl.assert_not_awaited()
    layer.group_add.assert_not_awaited()


def test_heartbeat_keeps_connection_when_online_cache_is_unavailable() -> None:
    """在线缓存刷新失败只推迟恢复，不关闭仍可重试的控制连接。"""
    consumer = SimpleNamespace(_node_client__node=SimpleNamespace(uuid=UUID('a0050000-0000-4000-8000-000000000001')),
        channel_name='active-control-channel', _node_client__auth=True, _node_client__closing=False, send_action=AsyncMock())
    channel_registry.register_channel(str(consumer._node_client__node.uuid), 'control', consumer)
    layer = SimpleNamespace(group_add=AsyncMock(), group_discard=AsyncMock())
    with patch.object(runtime, 'update_cache_timeout', new_callable=AsyncMock,
            side_effect=[RuntimeError('cache unavailable'), None]) as update:
        with patch('src.apps.core.realtime.channels_adapter.get_channel_layer', return_value=layer):
            async_to_sync(runtime.handle_heartbeat)(consumer)
            async_to_sync(runtime.handle_heartbeat)(consumer)
    assert layer.group_add.await_count == 2
    assert update.await_count == 2


def test_control_message_refresh_failure_does_not_close_connection() -> None:
    """Redis 故障不能把普通控制消息误判为协议错误并断开连接。"""
    consumer = NodeControlConsumer()
    consumer._node_client__auth = True
    consumer._node_client__closing = False
    consumer._node_client__node_uuid = 'a0050000-0000-4000-8000-000000000001'
    consumer._node_client__node = SimpleNamespace(uuid=UUID(consumer._node_client__node_uuid))
    consumer.channel_name = 'active-control-channel'
    consumer.close = AsyncMock()
    channel_registry.register_channel(consumer._node_client__node_uuid, 'control', consumer)
    with patch.object(runtime, 'update_cache_timeout', new_callable=AsyncMock,
            side_effect=RuntimeError('cache unavailable')):
        with patch.object(runtime.default_channels_node_adapter, 'register_node_channel', new_callable=AsyncMock):
            async_to_sync(consumer._receive_impl)(text_data='{"action":"node:heartbeat","data":{}}')
    consumer.close.assert_not_awaited()


def test_timeout_checker_survives_cache_error_and_recovers_ownership() -> None:
    """在线锁短暂不可用后恢复时，超时检查任务仍保持运行。"""
    consumer = SimpleNamespace(
        _node_client__node=SimpleNamespace(uuid=UUID('a0050000-0000-4000-8000-000000000001')),
        _node_client__config=SimpleNamespace(node=SimpleNamespace(timeout=3000)),
        channel_name='active-control-channel',
        _node_client__closing=False,
        close=AsyncMock(),
    )
    sleeps = 0

    async def fake_sleep(_seconds):
        nonlocal sleeps
        sleeps += 1
        if sleeps >= 3:
            consumer._node_client__closing = True

    with patch.object(runtime.cache, 'get', side_effect=[
            ConnectionError('cache unavailable'), False, consumer.channel_name, consumer.channel_name,
        ]):
        with patch.object(runtime.asyncio, 'sleep', side_effect=fake_sleep):
            async_to_sync(runtime.check_node_timeout)(consumer)
    assert sleeps == 3
    consumer.close.assert_not_awaited()
