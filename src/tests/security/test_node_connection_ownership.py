"""节点旧连接的迟到消息与断开不能夺取新连接所有权。"""
import json
from collections.abc import Iterator
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch
from uuid import UUID

from asgiref.sync import async_to_sync
from channels.exceptions import StopConsumer
import pytest

from src.apps.node_manager.node_client import channel_registry, runtime
from src.apps.node_manager.node_client import multi_channel
from src.util.cache_keys import CHANNEL_NODE_CLIENT

NODE_UUID = 'a0060000-0000-4000-8000-000000000001'


@pytest.fixture(autouse=True)
def isolated_registry() -> Iterator[None]:
    """每例使用独立的连接注册状态。"""
    with patch.dict(channel_registry._CHANNEL_CONSUMERS, clear=True), patch.dict(multi_channel._NODE_SESSIONS, clear=True):
        yield


def connection(name: str) -> multi_channel.NodeControlConsumer:
    """构造具有独立传输与资源清理能力的控制连接。"""
    consumer = multi_channel.NodeControlConsumer()
    consumer.channel_name = name
    consumer._node_client__auth = True
    consumer._node_client__node_uuid = NODE_UUID
    consumer._node_client__node = SimpleNamespace(uuid=UUID(NODE_UUID))
    consumer._node_client__session = SimpleNamespace(cleanup=AsyncMock())
    consumer.channel_layer = SimpleNamespace(group_discard=AsyncMock())
    consumer.close = AsyncMock()
    return consumer


def test_old_disconnect_preserves_replacement_connection_and_session() -> None:
    """旧连接只撤销自身订阅，不删除替代连接或发布离线状态。"""
    old, current = connection('old-channel'), connection('current-channel')
    multi_channel._register_channel(NODE_UUID, 'control', current)
    multi_channel._NODE_SESSIONS[NODE_UUID] = current._node_client__session
    with patch.object(multi_channel.cache, 'get', return_value=current.channel_name):
        with patch.object(multi_channel.cache, 'delete', side_effect=AssertionError('旧连接不得删除当前状态')):
            with patch.object(runtime, 'node_offline', new_callable=AsyncMock) as offline:
                with pytest.raises(StopConsumer):
                    async_to_sync(old.disconnect)(1006)
    assert multi_channel.get_control_consumer(NODE_UUID) is current
    assert multi_channel.get_node_session(NODE_UUID) is current._node_client__session
    current._node_client__session.cleanup.assert_not_awaited()
    offline.assert_not_awaited()
    old.channel_layer.group_discard.assert_awaited_once_with(f'{CHANNEL_NODE_CLIENT}_{NODE_UUID}', old.channel_name)


def test_old_heartbeat_cannot_reclaim_a_replacement_connection() -> None:
    """已认证旧连接的迟到心跳不刷新在线状态或重建旧订阅。"""
    old, current = connection('old-channel'), connection('current-channel')
    multi_channel._register_channel(NODE_UUID, 'control', current)
    layer = SimpleNamespace(group_add=AsyncMock())
    with patch.object(runtime, 'update_cache_timeout', new_callable=AsyncMock) as update:
        with patch('src.apps.core.realtime.channels_adapter.get_channel_layer', return_value=layer):
            async_to_sync(runtime.handle_heartbeat)(old, {})
    update.assert_not_awaited()
    layer.group_add.assert_not_awaited()
    assert multi_channel.get_control_consumer(NODE_UUID) is current


def test_old_control_message_is_rejected_before_refresh_or_dispatch() -> None:
    """所有旧控制消息在修改协调状态前被隔离。"""
    old, current = connection('old-channel'), connection('current-channel')
    multi_channel._register_channel(NODE_UUID, 'control', current)
    with patch.object(runtime, 'update_cache_timeout', new_callable=AsyncMock) as update:
        async_to_sync(old._receive_impl)(text_data=json.dumps({'action': 'ping'}))
    update.assert_not_awaited()
    old.close.assert_awaited_once()


@pytest.mark.parametrize('failed_stage', ['cache', 'session'])
def test_disconnect_failure_releases_only_its_local_registration(failed_stage: str) -> None:
    """协调或资源清理失败仍撤销当前连接，允许后续安全重连。"""
    consumer = connection('current-channel')
    session = consumer._node_client__session
    multi_channel._register_channel(NODE_UUID, 'control', consumer)
    multi_channel._NODE_SESSIONS[NODE_UUID] = session
    if failed_stage == 'session':
        session.cleanup.side_effect = RuntimeError('cleanup unavailable')
    with patch.object(multi_channel.cache, 'get') as cached:
        if failed_stage == 'cache':
            cached.side_effect = RuntimeError('cache unavailable')
        else:
            cached.return_value = 'other-control-channel'
        with pytest.raises(StopConsumer):
            async_to_sync(consumer.disconnect)(1006)
    assert multi_channel.get_control_consumer(NODE_UUID) is None
    assert multi_channel.get_node_session(NODE_UUID) is None
    session.cleanup.assert_awaited_once()


def test_missing_online_lock_releases_stale_control_for_recovery() -> None:
    """Redis 丢失在线锁后，恢复连接可替换无法接收消息的陈旧控制会话。"""
    stale = connection('stale-channel')
    session = stale._node_client__session
    multi_channel._register_channel(NODE_UUID, 'control', stale)
    multi_channel._NODE_SESSIONS[NODE_UUID] = session
    async_to_sync(multi_channel._release_stale_control)(NODE_UUID, stale, session)
    assert multi_channel.get_control_consumer(NODE_UUID) is None
    assert multi_channel.get_node_session(NODE_UUID) is None
    assert stale._node_client__closing is True
    assert stale._node_client__session is None
    session.cleanup.assert_awaited_once()
