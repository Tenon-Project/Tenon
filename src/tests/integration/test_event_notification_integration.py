"""EventBus → Notification 集成测试 — 端到端事件流验证。

验证从 default_event_bus 发布事件 → 订阅者处理 → Message/UserMessage 创建的完整链路。

场景：
1. node.offline（WebSocket 断连生命周期）→ 通知组操作员
2. node.offline（心跳清扫器）→ 通知组操作员
3. 限流：5 分钟内同事件+同实体 → 仅一条通知
4. cluster.node.tags_changed → 通知含动态规则组的操作员
5. cluster.task.run_finished（failed > 0）→ 通知任务组操作员
"""
from __future__ import annotations

import uuid as _uuid
from datetime import datetime

from django.core.cache import cache
from django.test import TransactionTestCase, override_settings

from src.tests.base import BaseTestCase

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import DomainEventBus, default_event_bus
from src.apps.group.events import ClusterEventTypes
from src.apps.message.models import Message, UserMessage
from src.apps.message.subscribers import register_notification_subscribers
from src.util.cache_keys import CACHE_PREFIX_NOTIFICATION_RATE_LIMIT


def _make_event(event_type: str, payload: dict) -> DomainEvent:
    """构造指定类型与载荷的领域事件。"""
    return DomainEvent(
        event_id=str(_uuid.uuid4()),
        event_type=event_type,
        occurred_at=datetime.now(),
        actor=None,
        payload=payload,
    )


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class EventNotificationIntegrationBase(BaseTestCase, TransactionTestCase):
    """集成测试基类：构建真实 fixture，使用 TransactionTestCase 支持 on_commit。"""

    def setUp(self):
        """构建用户、节点、集群、访问策略与事件订阅等完整夹具。"""
        super().setUp()
        cache.clear()

        from src.apps.group.manager.models import (
            GroupAccessPolicy,
            NodeGroupMembership,
            NodeGroupRule,
        )
        from src.apps.node_manager.models import Node

        self.operator1 = self.create_user("integ_op1", email="op1@integ.com")
        self.operator2 = self.create_user("integ_op2", email="op2@integ.com")
        self.outsider = self.create_user("integ_outsider", email="out@integ.com")

        self.node1 = Node.objects.create(
            uuid=_uuid.uuid4(), name="integ-node-1",
            token_hash="ih1", token_salt="is1",
        )
        self.node2 = Node.objects.create(
            uuid=_uuid.uuid4(), name="integ-node-2",
            token_hash="ih2", token_salt="is2",
        )

        self.group1 = self.create_group("集成集群A", leader=self.operator1)
        self.group2 = self.create_group("集成集群B", leader=self.operator2)

        NodeGroupMembership.objects.create(node=self.node1, group=self.group1, primary=True)
        NodeGroupMembership.objects.create(node=self.node2, group=self.group2, primary=True)

        GroupAccessPolicy.objects.create(group=self.group1, user=self.operator1)
        GroupAccessPolicy.objects.create(group=self.group2, user=self.operator2)

        self.bus = DomainEventBus()
        register_notification_subscribers()
        from src.apps.message.subscribers import (
            _on_node_offline,
            _on_cluster_task_run_finished,
            _on_node_tags_changed,
        )
        self.bus.subscribe("node.offline", _on_node_offline)
        self.bus.subscribe(
            ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED,
            _on_cluster_task_run_finished,
        )
        self.bus.subscribe(
            ClusterEventTypes.NODE_TAGS_CHANGED,
            _on_node_tags_changed,
        )

    def tearDown(self):
        """清理缓存与全部通知记录。"""
        cache.clear()
        Message.objects.all().delete()
        UserMessage.objects.all().delete()

    def _user_message_count(self, user_id: int) -> int:
        """统计指定用户的站内通知数量。"""
        return UserMessage.objects.filter(user_id=user_id).count()

    def _user_messages(self, user_id: int):
        """返回指定用户的通知查询集（预取 Message）。"""
        return UserMessage.objects.filter(user_id=user_id).select_related("message")


class NodeOfflineWebSocketDisconnectTest(EventNotificationIntegrationBase):
    """node.offline 从 WebSocket 断连生命周期发布 → 通知组操作员。"""

    def test_creates_message_for_group_operator(self):
        """断连来源的 node.offline 事件为集群操作员创建含节点名的通知。"""
        event = _make_event("node.offline", {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
            "source": "websocket_disconnect",
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.operator1.id), 1)
        msg = self._user_messages(self.operator1.id).first()
        self.assertIn("离线", msg.message.title)
        self.assertIn(self.node1.name, msg.message.title)

    def test_no_message_for_unrelated_user(self):
        """与节点无关的用户不收到任何通知。"""
        event = _make_event("node.offline", {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
            "source": "websocket_disconnect",
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.outsider.id), 0)
        self.assertEqual(self._user_message_count(self.operator2.id), 0)


class NodeOfflineHeartbeatSweeperTest(EventNotificationIntegrationBase):
    """node.offline 从心跳清扫器发布 → 通知组操作员。"""

    def test_creates_message_for_group_operator(self):
        """心跳清扫器来源的 node.offline 事件同样通知操作员。"""
        event = _make_event("node.offline", {
            "uuid": str(self.node2.uuid),
            "name": self.node2.name,
            "source": "heartbeat_sweeper",
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.operator2.id), 1)
        msg = self._user_messages(self.operator2.id).first()
        self.assertIn("离线", msg.message.title)
        self.assertIn(self.node2.name, msg.message.title)


class NodeOfflineRateLimitTest(EventNotificationIntegrationBase):
    """限流：5 分钟内 disconnect + sweeper 同一节点 → 仅一条通知。"""

    def test_duplicate_events_within_ttl_produce_single_notification(self):
        """TTL 内双来源重复事件只产生一条通知（限流生效）。"""
        event1 = _make_event("node.offline", {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
            "source": "websocket_disconnect",
        })
        self.bus.publish(event1)
        count_after_first = self._user_message_count(self.operator1.id)

        event2 = _make_event("node.offline", {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
            "source": "heartbeat_sweeper",
        })
        self.bus.publish(event2)
        count_after_second = self._user_message_count(self.operator1.id)

        self.assertEqual(count_after_first, 1)
        self.assertEqual(count_after_second, 1)

    def test_notification_allowed_after_rate_limit_expiry(self):
        """限流键过期后再次发布可产生新通知。"""
        event = _make_event("node.offline", {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
        })
        self.bus.publish(event)

        rate_key = f"{CACHE_PREFIX_NOTIFICATION_RATE_LIMIT}node.offline:{self.node1.uuid}"
        cache.delete(rate_key)

        self.bus.publish(event)
        self.assertEqual(self._user_message_count(self.operator1.id), 2)


class NodeTagsChangedTest(EventNotificationIntegrationBase):
    """cluster.node.tags_changed → 通知含动态规则组的操作员。"""

    def setUp(self):
        """为集群附加动态规则组（env:prod 标签匹配）。"""
        super().setUp()
        from src.apps.group.manager.models import NodeGroupRule
        NodeGroupRule.objects.create(
            group=self.group1,
            kind="dynamic",
            expression={"tag": "env:prod"},
        )

    def test_notifies_dynamic_group_operator(self):
        """标签变更事件通知动态规则组的操作员。"""
        event = _make_event(ClusterEventTypes.NODE_TAGS_CHANGED, {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.operator1.id), 1)
        msg = self._user_messages(self.operator1.id).first()
        self.assertIn("标签变更", msg.message.title)
        self.assertIn(self.node1.name, msg.message.title)

    def test_no_notification_when_no_dynamic_groups(self):
        """无动态规则组时标签变更不产生通知。"""
        from src.apps.group.manager.models import NodeGroupRule
        NodeGroupRule.objects.all().delete()

        event = _make_event(ClusterEventTypes.NODE_TAGS_CHANGED, {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.operator1.id), 0)

    def test_outsider_receives_no_notification(self):
        """无关用户不收到标签变更通知。"""
        event = _make_event(ClusterEventTypes.NODE_TAGS_CHANGED, {
            "uuid": str(self.node1.uuid),
            "name": self.node1.name,
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.outsider.id), 0)


class ClusterTaskFailureTest(EventNotificationIntegrationBase):
    """cluster.task.run_finished（failed > 0）→ 通知任务组操作员。"""

    def setUp(self):
        """创建归属于集群 A 的周期任务。"""
        super().setUp()
        from src.apps.group.group_task.models import GroupTask
        self.task = GroupTask.objects.create(
            uuid=_uuid.uuid4(),
            name="集成备份任务",
            node_group=self.group1,
            exec_type="cycle",
            command="echo backup",
        )

    def test_notifies_group_operator_on_failure(self):
        """任务失败（failed > 0）时通知任务所属集群操作员。"""
        event = _make_event(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, {
            "task_uuid": str(self.task.uuid),
            "success": False,
            "failed": 2,
            "batch_uuid": str(_uuid.uuid4()),
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.operator1.id), 1)
        msg = self._user_messages(self.operator1.id).first()
        self.assertIn("失败", msg.message.title)
        self.assertIn(self.task.name, msg.message.title)

    def test_no_notification_on_full_success(self):
        """全部成功（failed=0）不产生失败通知。"""
        event = _make_event(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, {
            "task_uuid": str(self.task.uuid),
            "success": True,
            "failed": 0,
            "batch_uuid": str(_uuid.uuid4()),
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.operator1.id), 0)

    def test_no_notification_for_outsider(self):
        """无关用户与其他集群操作员均不收到任务失败通知。"""
        event = _make_event(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, {
            "task_uuid": str(self.task.uuid),
            "success": False,
            "failed": 1,
            "batch_uuid": str(_uuid.uuid4()),
        })
        self.bus.publish(event)

        self.assertEqual(self._user_message_count(self.outsider.id), 0)
        self.assertEqual(self._user_message_count(self.operator2.id), 0)
