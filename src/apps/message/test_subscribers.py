"""消息中心事件订阅测试 — node.offline / cluster.task.run_finished / cluster.node.tags_changed"""
from __future__ import annotations

import uuid as _uuid
from datetime import datetime
from unittest.mock import patch

from django.core.cache import cache
from django.test import TestCase, TransactionTestCase, override_settings

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import DomainEventBus
from src.apps.group.events import ClusterEventTypes
from src.util.cache_keys import CACHE_PREFIX_NOTIFICATION_RATE_LIMIT


def _make_event(event_type: str, payload: dict) -> DomainEvent:
    """构造用于订阅测试的域事件对象。

    Args:
        event_type: 事件类型名称。
        payload: 事件载荷字典。

    Returns:
        构造好的 ``DomainEvent`` 实例。
    """
    return DomainEvent(
        event_id=str(_uuid.uuid4()),
        event_type=event_type,
        occurred_at=datetime.now(),
        actor=None,
        payload=payload,
    )


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class NotificationSubscriberTests(TransactionTestCase):
    """基类：创建用户、节点、集群和访问策略的公共 fixture。

    使用 TransactionTestCase: 插件总线的处理器在独立线程/连接上查询数据，
    TestCase 的外层事务会让 SQLite 报 "database table is locked"。
    """

    def setUp(self):
        """初始化测试所需的用户、节点、集群与访问策略数据。"""
        cache.clear()
        from src.apps.user_manager.models import User
        from src.apps.node_manager.models import Node
        from src.apps.group.manager.models import Node_Group, NodeGroupMembership, GroupAccessPolicy
        from src.apps.permission_manager.models import (
            GroupPermissionNode,
            PermissionGroup,
            UserGroupMembership,
        )
        from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService

        PermissionSeedService().sync_tables()

        admin_group, _ = PermissionGroup.objects.get_or_create(
            key='super_admin',
            defaults={'name': '超级管理员', 'weight': 1000, 'disable': False, 'builtin': True},
        )
        GroupPermissionNode.objects.get_or_create(
            group=admin_group,
            node='*',
            context_hash='global',
            defaults={'value': True, 'contexts': {}},
        )
        self.operator1 = User.objects.create(
            userName='op1', realName='操作员1', email='op1@test.com',
            password='x', passwordSalt='salt_op1', disable=False, isNewUser=False,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.operator1, group=admin_group, context_hash='global', defaults={'contexts': {}}
        )

        self.operator2 = User.objects.create(
            userName='op2', realName='操作员2', email='op2@test.com',
            password='x', passwordSalt='salt_op2', disable=False, isNewUser=False,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.operator2, group=admin_group, context_hash='global', defaults={'contexts': {}}
        )

        self.outsider = User.objects.create(
            userName='outsider', realName='无关用户', email='out@test.com',
            password='x', passwordSalt='salt_outsider', disable=False, isNewUser=False,
        )

        self.node1 = Node.objects.create(
            uuid=_uuid.uuid4(), name='node-1',
            token_hash='h1', token_salt='s1',
        )
        self.node2 = Node.objects.create(
            uuid=_uuid.uuid4(), name='node-2',
            token_hash='h2', token_salt='s2',
        )

        self.group1 = Node_Group.objects.create(name='集群A', leader=self.operator1)
        self.group2 = Node_Group.objects.create(name='集群B', leader=self.operator2)

        NodeGroupMembership.objects.create(node=self.node1, group=self.group1, primary=True)
        NodeGroupMembership.objects.create(node=self.node2, group=self.group2, primary=True)

        GroupAccessPolicy.objects.create(group=self.group1, user=self.operator1)
        GroupAccessPolicy.objects.create(group=self.group2, user=self.operator2)

    def tearDown(self):
        """每个测试后清理缓存避免限流状态互相干扰。"""
        cache.clear()

    def _bus_with_subscribers(self) -> DomainEventBus:
        """创建一个隔离的事件总线并注册通知订阅者。

        Returns:
            已绑定节点离线、任务完成与标签变更订阅者的 ``DomainEventBus``。
        """
        bus = DomainEventBus()
        from src.apps.message.subscribers import (
            _on_node_offline,
            _on_cluster_task_run_finished,
            _on_node_tags_changed,
        )
        bus.subscribe("node.offline", _on_node_offline)
        bus.subscribe(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, _on_cluster_task_run_finished)
        bus.subscribe(ClusterEventTypes.NODE_TAGS_CHANGED, _on_node_tags_changed)
        return bus


class ProductionWiringTests(NotificationSubscriberTests):
    """验证生产实际的发布路径也能触发通知，而不只是隔离总线。"""

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_node_offline_from_extensions_bus_reaches_notification(self, mock_send):
        """验证扩展总线发布的节点离线事件可正常触发站内通知。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        # 真实启动时由 MessageConfig.ready() 完成登记
        from src.apps.message.subscribers import register_notification_subscribers

        register_notification_subscribers()

        from src.apps.plugin.core.event_bus import EventBus

        # 生产发布方（Node 客户端）用的是扩展总线
        EventBus().publish_sync(
            "node.offline",
            {"uuid": str(self.node1.uuid), "name": self.node1.name},
        )

        assert mock_send.called, "插件总线的 node.offline 没有触发站内通知"
        called_ids = set(mock_send.call_args.kwargs['recipient_ids'])
        self.assertIn(self.operator1.id, called_ids)

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_subscriber_registration_is_idempotent(self, mock_send):
        """验证重复调用订阅注册函数不会叠加重复处理器。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        from src.apps.message.subscribers import register_notification_subscribers
        from src.apps.plugin.core.event_bus import EventBus

        register_notification_subscribers()
        register_notification_subscribers()
        handlers = [
            item["handler"]
            for item in EventBus().get_subscribers("node.offline")
            if item["plugin_id"] == "system"
        ]
        self.assertEqual(len(handlers), 1, "重复注册叠加了额外订阅者")


class NodeOfflineTests(NotificationSubscriberTests):
    """节点离线事件通知测试。"""

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_notifies_group_operators_on_node_offline(self, mock_send):
        """验证节点离线时会通知所属集群操作员且附带正确跳转链接。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        event = _make_event("node.offline", {"uuid": str(self.node1.uuid), "name": self.node1.name})
        bus.publish(event)

        called_ids = set(mock_send.call_args.kwargs['recipient_ids'])
        self.assertIn(self.operator1.id, called_ids)
        self.assertNotIn(self.outsider.id, called_ids)
        # 跳转落点必须是收件人权限可达的集群工作区
        self.assertEqual(
            mock_send.call_args.kwargs['link_url'],
            '/node_manager/cluster/workspace',
        )

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_no_cross_group_leakage(self, mock_send):
        """验证节点离线通知不会泄露给无关集群的操作员。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        event = _make_event("node.offline", {"uuid": str(self.node1.uuid), "name": self.node1.name})
        bus.publish(event)

        called_ids = set(mock_send.call_args.kwargs['recipient_ids'])
        self.assertNotIn(self.operator2.id, called_ids)

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_rate_limit_suppresses_duplicate_within_ttl(self, mock_send):
        """验证限流窗口内重复的节点离线事件不会重复发信。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        event = _make_event("node.offline", {"uuid": str(self.node1.uuid), "name": self.node1.name})
        bus.publish(event)
        first_call_count = mock_send.call_count

        bus.publish(event)
        self.assertEqual(mock_send.call_count, first_call_count)

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_rate_limit_allows_after_ttl_expiry(self, mock_send):
        """验证限流键过期后再次发生的节点离线事件可以重新通知。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        event = _make_event("node.offline", {"uuid": str(self.node1.uuid), "name": self.node1.name})
        bus.publish(event)
        first_count = mock_send.call_count

        rate_key = f"{CACHE_PREFIX_NOTIFICATION_RATE_LIMIT}node.offline:{self.node1.uuid}"
        cache.delete(rate_key)

        bus.publish(event)
        self.assertGreater(mock_send.call_count, first_count)

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_skips_node_without_group(self, mock_send):
        """验证未加入任何集群的节点离线时跳过通知。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        from src.apps.node_manager.models import Node
        orphan = Node.objects.create(
            uuid=_uuid.uuid4(), name='orphan',
            token_hash='h3', token_salt='s3',
        )
        bus = self._bus_with_subscribers()
        event = _make_event("node.offline", {"uuid": str(orphan.uuid), "name": orphan.name})
        bus.publish(event)
        mock_send.assert_not_called()

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_skips_event_without_uuid(self, mock_send):
        """验证缺少节点 UUID 的离线事件会被忽略。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        bus = self._bus_with_subscribers()
        event = _make_event("node.offline", {"name": "unknown"})
        bus.publish(event)
        mock_send.assert_not_called()


class TaskRunFinishedTests(NotificationSubscriberTests):
    """集群任务完成事件通知测试。"""

    def setUp(self):
        """创建归属于测试集群的示例任务。"""
        super().setUp()
        from src.apps.group.group_task.models import GroupTask
        self.task = GroupTask.objects.create(
            uuid=_uuid.uuid4(),
            name='备份任务',
            node_group=self.group1,
            exec_type='cycle',
            command='echo backup',
        )

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_notifies_on_failure(self, mock_send):
        """验证集群任务存在失败节点时通知所属集群操作员并包含失败数。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        event = _make_event(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, {
            "task_uuid": str(self.task.uuid),
            "success": False,
            "failed": 2,
            "batch_uuid": str(_uuid.uuid4()),
        })
        bus.publish(event)

        called_ids = set(mock_send.call_args.kwargs['recipient_ids'])
        self.assertIn(self.operator1.id, called_ids)
        self.assertNotIn(self.operator2.id, called_ids)
        self.assertNotIn(self.outsider.id, called_ids)
        # 跳转必须带上任务所属集群，避免落到上次选择的其它集群
        self.assertEqual(
            mock_send.call_args.kwargs['link_url'],
            f'/node_manager/cluster/workspace/tasks?group_id={self.task.node_group_id}',
        )
        # 正文必须反映真实失败数，而不是恒为 0
        self.assertIn('失败节点数: 2', mock_send.call_args.kwargs['content'])

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_no_notification_on_full_success(self, mock_send):
        """验证任务全部成功时不发送失败通知。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        bus = self._bus_with_subscribers()
        event = _make_event(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, {
            "task_uuid": str(self.task.uuid),
            "success": True,
            "failed": 0,
            "batch_uuid": str(_uuid.uuid4()),
        })
        bus.publish(event)
        mock_send.assert_not_called()

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_rate_limit_on_task_failure(self, mock_send):
        """验证同一批次的任务失败通知受限流保护。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        batch_uuid = str(_uuid.uuid4())
        event = _make_event(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, {
            "task_uuid": str(self.task.uuid),
            "success": False,
            "failed": 1,
            "batch_uuid": batch_uuid,
        })
        bus.publish(event)
        first_count = mock_send.call_count

        bus.publish(event)
        self.assertEqual(mock_send.call_count, first_count)

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_skips_missing_task(self, mock_send):
        """验证任务记录不存在时跳过通知。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        bus = self._bus_with_subscribers()
        event = _make_event(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, {
            "task_uuid": str(_uuid.uuid4()),
            "success": False,
            "failed": 1,
        })
        bus.publish(event)
        mock_send.assert_not_called()


class NodeTagsChangedTests(NotificationSubscriberTests):
    """节点标签变更事件通知测试。"""

    def setUp(self):
        """为测试集群添加动态规则以接收标签变更通知。"""
        super().setUp()
        from src.apps.group.manager.models import NodeGroupRule
        NodeGroupRule.objects.create(
            group=self.group1,
            kind="dynamic",
            expression={"tag": "env:prod"},
        )

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_notifies_dynamic_group_operators(self, mock_send):
        """验证节点标签变更时通知包含动态规则的集群操作员。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        event = _make_event(ClusterEventTypes.NODE_TAGS_CHANGED, {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
        })
        bus.publish(event)

        called_ids = set(mock_send.call_args.kwargs['recipient_ids'])
        self.assertIn(self.operator1.id, called_ids)

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_no_notification_when_no_dynamic_groups(self, mock_send):
        """验证不存在动态规则集群时不发送标签变更通知。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        from src.apps.group.manager.models import NodeGroupRule
        NodeGroupRule.objects.all().delete()

        bus = self._bus_with_subscribers()
        event = _make_event(ClusterEventTypes.NODE_TAGS_CHANGED, {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
        })
        bus.publish(event)
        mock_send.assert_not_called()

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_rate_limit_on_tags_changed(self, mock_send):
        """验证节点标签变更通知在限流窗口内不会重复发送。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        mock_send.return_value = True
        bus = self._bus_with_subscribers()
        event = _make_event(ClusterEventTypes.NODE_TAGS_CHANGED, {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
        })
        bus.publish(event)
        first_count = mock_send.call_count

        bus.publish(event)
        self.assertEqual(mock_send.call_count, first_count)

    @patch('src.apps.message.subscribers.NotificationService.send_messages_bulk')
    def test_skips_event_without_uuid(self, mock_send):
        """验证缺少节点 UUID 的标签变更事件会被忽略。

        Args:
            mock_send: ``send_messages_bulk`` 的 Mock 对象。
        """
        bus = self._bus_with_subscribers()
        event = _make_event(ClusterEventTypes.NODE_TAGS_CHANGED, {"name": "orphan"})
        bus.publish(event)
        mock_send.assert_not_called()


class RegisterSubscribersTests(TestCase):
    """订阅者注册函数单元测试。"""

    def test_register_subscribers_adds_handlers_to_bus(self):
        """验证注册函数会把各处理器分别挂载到插件总线与域事件总线。"""
        from src.apps.core.events.bus import default_event_bus
        from src.apps.message.subscribers import (
            _on_cluster_task_run_finished,
            _on_node_tags_changed,
            _plugin_bus_node_offline,
            register_notification_subscribers,
        )
        from src.apps.plugin.core.event_bus import EventBus

        register_notification_subscribers()

        # 节点离线由插件总线发布，其余集群事件在域事件总线
        plugin_handlers = [
            item["handler"] for item in EventBus().get_subscribers("node.offline")
        ]
        self.assertIn(_plugin_bus_node_offline, plugin_handlers)
        self.assertIn(
            _on_cluster_task_run_finished,
            default_event_bus._subscribers.get(
                ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, []
            ),
        )
        self.assertIn(
            _on_node_tags_changed,
            default_event_bus._subscribers.get(
                ClusterEventTypes.NODE_TAGS_CHANGED, []
            ),
        )
