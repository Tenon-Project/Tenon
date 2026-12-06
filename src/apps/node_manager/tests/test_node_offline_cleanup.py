"""多通道节点断连时必须完成离线清理。

历史缺陷：``disconnect`` 的清理块用了未导入的
``CACHE_PREFIX_NODE_SERVICE_ENDPOINT``，NameError 被宽 ``except`` 捕获后，
「广播 node.offline / 结束节点事件 / 中止集群任务 / 标记插件离线」整段被跳过。
训练调度器订阅 ``node.offline`` 下线 GPU 设备，事件不达就会继续把任务派给
已经断开的节点。

这里直接调用 ``_mark_node_offline``，验证：
1. ``node.offline`` 一定会广播；
2. 单步失败不影响后续步骤（逐步容错）。
"""
from __future__ import annotations

from asgiref.sync import sync_to_async
from unittest.mock import patch

import pytest

from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.tests.base import BaseTestCase


class _FakeConsumer:
    """只提供 ``_mark_node_offline`` 需要的属性。"""

    def __init__(self, node: Node, node_uuid: str) -> None:
        self._node_client__node = node
        self._node_client__node_uuid = node_uuid
        self._node_client__name = node.name
        self._node_client__ip = '10.0.0.9'
        body = Node_BaseInfo.objects.filter(node=node).first()
        if body is None:
            body = Node_BaseInfo.objects.create(node=node, online=True)
        self._node_client__node_base_info = body


class NodeOfflineCleanupTests(BaseTestCase):
    """断连清理的行为契约。"""

    def _make_node(self, name: str) -> Node:
        node = self.create_node(name=name)
        Node_BaseInfo.objects.update_or_create(
            node=node, defaults={'online': True},
        )
        Node_Event.objects.create(
            node=node, type='CPU', level='Info', description='进行中事件',
        )
        return node

    @pytest.mark.asyncio
    async def test_offline_event_is_published_and_events_closed(self) -> None:
        from src.apps.node_manager.node_client.multi_channel import (
            MultiChannelNodeConsumer,
        )

        node = await sync_to_async(self._make_node, thread_sensitive=True)('cleanup-node-a')
        consumer = await sync_to_async(
            _FakeConsumer, thread_sensitive=True,
        )(node, str(node.uuid))

        with patch('src.apps.plugin.core.event_bus.EventBus') as bus_cls:
            await MultiChannelNodeConsumer._mark_node_offline(
                consumer, str(node.uuid), 'online-key',
            )

        published = [call.args[0] for call in bus_cls.return_value.publish_sync.call_args_list]
        assert 'node.offline' in published, (
            '断连必须广播 node.offline，训练调度器依赖它下线 GPU 设备'
        )

        def _assert_db() -> None:
            node.refresh_from_db()
            assert Node_BaseInfo.objects.get(node=node).online is False
            assert Node_Event.objects.filter(
                node=node, end_time__isnull=True,
            ).count() == 0, '节点断开时未结束的事件必须补写 end_time'

        await sync_to_async(_assert_db, thread_sensitive=True)()

    @pytest.mark.asyncio
    async def test_single_step_failure_does_not_skip_remaining_steps(self) -> None:
        """任一步失败都不能让后续步骤整体跳过（NameError 事故的回归）。"""
        from src.apps.node_manager.node_client.multi_channel import (
            MultiChannelNodeConsumer,
        )

        node = await sync_to_async(self._make_node, thread_sensitive=True)('cleanup-node-b')
        consumer = await sync_to_async(
            _FakeConsumer, thread_sensitive=True,
        )(node, str(node.uuid))

        with patch('src.apps.plugin.core.event_bus.EventBus') as bus_cls, \
                patch(
                    'src.apps.node_manager.node_client.runtime.node_offline',
                    side_effect=RuntimeError('boom'),
                ):
            await MultiChannelNodeConsumer._mark_node_offline(
                consumer, str(node.uuid), 'online-key',
            )

        published = [call.args[0] for call in bus_cls.return_value.publish_sync.call_args_list]
        assert 'node.offline' in published

        def _assert_events_closed() -> None:
            assert Node_Event.objects.filter(
                node=node, end_time__isnull=True,
            ).count() == 0, 'runtime.node_offline 失败不应阻断关闭事件'

        await sync_to_async(_assert_events_closed, thread_sensitive=True)()

    @pytest.mark.asyncio
    async def test_publish_failure_does_not_skip_remaining_cleanup(self) -> None:
        """事件总线自身抛错时，后续清理仍必须完成。

        publish_sync 在线程层失败会向上抛。若它位于逐步容错之外，抛错会让
        结束事件、标记插件离线等 11 步全部跳过——与「单步失败连坐」同类。
        """
        from src.apps.node_manager.node_client.multi_channel import (
            MultiChannelNodeConsumer,
        )

        node = await sync_to_async(self._make_node, thread_sensitive=True)('cleanup-node-c')
        consumer = await sync_to_async(
            _FakeConsumer, thread_sensitive=True,
        )(node, str(node.uuid))

        with patch('src.apps.plugin.core.event_bus.EventBus') as bus_cls:
            bus_cls.return_value.publish_sync.side_effect = RuntimeError('event bus down')
            await MultiChannelNodeConsumer._mark_node_offline(
                consumer, str(node.uuid), 'online-key',
            )

        def _assert_cleanup_done() -> None:
            assert Node_BaseInfo.objects.get(node=node).online is False, (
                '广播失败不应阻断把节点标记为离线'
            )
            assert Node_Event.objects.filter(
                node=node, end_time__isnull=True,
            ).count() == 0, '广播失败不应阻断关闭事件'

        await sync_to_async(_assert_cleanup_done, thread_sensitive=True)()
