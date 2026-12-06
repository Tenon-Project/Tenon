"""多通道 disconnect 的门控判定。

原 `NameError` 事故的触发条件正是「门控通过后进入清理块」，但此前只有
`_mark_node_offline` 的行为测试，没有验证 disconnect 到底在什么时候才会
触发离线清理。这里固化三条 gating 分支：

1. 非 control 通道 → 不清理（只有 control 拥有会话）。
2. control 但 owns_session=False（会话已被新连接接管）→ 不清理。
3. control + owns_session=True 但在线锁归属别的连接 → 不清理。
4. control + owns_session=True 且在线锁归自己 → 必须清理。
"""
from __future__ import annotations

from unittest.mock import AsyncMock, Mock, patch

import pytest

from src.tests.base import BaseTestCase


class DisconnectGatingTests(BaseTestCase):
    """disconnect 只在「本连接拥有会话且持有在线锁」时清理。"""

    def _make_consumer(self, node, *, channel_kind: str, channel_name: str):
        """构造一个只填了 disconnect 所需属性的 consumer 实例。"""
        from src.apps.node_manager.node_client.multi_channel import (
            MultiChannelNodeConsumer,
        )

        consumer = object.__new__(MultiChannelNodeConsumer)
        consumer.channel_kind = channel_kind
        consumer.channel_name = channel_name
        consumer._node_client__auth = True
        consumer._node_client__closing = False
        consumer._node_client__node = node
        consumer._node_client__node_uuid = str(node.uuid)
        consumer._node_client__name = node.name
        consumer._node_client__ip = '10.0.0.7'
        consumer._node_client__session = object()
        consumer.channel_layer = Mock()
        consumer.channel_layer.group_discard = AsyncMock()
        return consumer

    async def _run_disconnect(self, consumer, *, owns_session: bool, online_owner):
        """跑 disconnect 并返回 _mark_node_offline 是否被调用。"""
        from src.apps.node_manager.node_client import multi_channel

        calls: list[tuple[str, str]] = []

        async def _fake_mark(self_arg, node_uuid: str, online_key: str) -> None:
            calls.append((node_uuid, online_key))

        with patch.object(multi_channel, 'get_channel_consumer', return_value=consumer), \
                patch.object(
                    multi_channel, '_NODE_SESSIONS',
                    {str(consumer._node_client__node.uuid):
                     consumer._node_client__session if owns_session else object()},
                ), \
                patch.object(multi_channel.cache, 'get', return_value=online_owner), \
                patch.object(multi_channel.runtime, 'cancel_runtime_tasks', Mock()), \
                patch.object(multi_channel.MultiChannelNodeConsumer, '_mark_node_offline', _fake_mark):
            from channels.exceptions import StopConsumer

            with pytest.raises(StopConsumer):
                await consumer.disconnect(1000)
        return calls

    @pytest.mark.asyncio
    async def test_non_control_channel_never_runs_offline_cleanup(self) -> None:
        node = await self._async(self._make_node, 'gate-node-a')
        consumer = await self._async(
            self._make_consumer, node, channel_kind='telemetry', channel_name='ch-a',
        )

        calls = await self._run_disconnect(consumer, owns_session=True, online_owner='ch-a')

        assert calls == [], '只有 control 通道拥有会话，次通道不应触发离线清理'

    @pytest.mark.asyncio
    async def test_control_without_session_ownership_skips_cleanup(self) -> None:
        node = await self._async(self._make_node, 'gate-node-b')
        consumer = await self._async(
            self._make_consumer, node, channel_kind='control', channel_name='ch-b',
        )

        calls = await self._run_disconnect(consumer, owns_session=False, online_owner='ch-b')

        assert calls == [], '会话已被新连接接管时旧连接不得清理'

    @pytest.mark.asyncio
    async def test_control_with_foreign_online_lock_skips_cleanup(self) -> None:
        node = await self._async(self._make_node, 'gate-node-c')
        consumer = await self._async(
            self._make_consumer, node, channel_kind='control', channel_name='ch-c',
        )

        calls = await self._run_disconnect(consumer, owns_session=True, online_owner='other-ch')

        assert calls == [], '在线锁归属别的连接时不得清理'

    @pytest.mark.asyncio
    async def test_control_owner_runs_offline_cleanup(self) -> None:
        node = await self._async(self._make_node, 'gate-node-d')
        consumer = await self._async(
            self._make_consumer, node, channel_kind='control', channel_name='ch-d',
        )

        calls = await self._run_disconnect(consumer, owns_session=True, online_owner='ch-d')

        assert len(calls) == 1, '拥有会话且持有在线锁的连接必须执行离线清理'
        assert 'online' in calls[0][1], f'离线清理必须传在线锁 key，实际: {calls[0][1]}'

    async def _async(self, func, *args, **kwargs):
        """把同步 fixture 调用搬进线程，避免 async 上下文直连 ORM。"""
        from asgiref.sync import sync_to_async

        return await sync_to_async(func, thread_sensitive=True)(*args, **kwargs)

    def _make_node(self, name: str):
        return self.create_node(name=name)
