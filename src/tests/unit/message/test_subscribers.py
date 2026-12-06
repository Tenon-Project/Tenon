"""消息中心事件订阅器分支覆盖测试。

覆盖分支：
1. _rate_limit_acquire: 空 entity_id → True; cache.add 成功 → True; cache.add 异常 → True
2. _operator_user_ids_for_group: group=None → 空; 有 leader_id; 有 policy user_ids
3. _send_to_users: 发送成功计数; 发送异常不中断
4. _on_node_offline: 无 uuid → 返回; 限流 → 返回; 无用户 → 返回; 正常发送
5. _on_cluster_task_run_finished: 无 task_uuid → 返回; 成功且无失败 → 返回;
    有失败但无用户 → 返回; 正常发送
6. _on_node_tags_changed: 无 uuid → 返回; 限流 → 返回;
    无动态规则组 → 返回; 正常发送
7. register_notification_subscribers: 注册 3 个事件
"""
from datetime import datetime
from unittest.mock import patch, MagicMock

from django.test import TestCase, override_settings
from django.core.cache import cache

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.events import DomainEvent


def _make_event(event_type, payload, actor=None):
    return DomainEvent(
        event_id="evt-1",
        event_type=event_type,
        occurred_at=datetime.now(),
        actor=actor or AuthPrincipal.anonymous(),
        payload=payload,
    )


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestRateLimitAcquire(TestCase):
    """_rate_limit_acquire 分支覆盖。"""

    def setUp(self):
        cache.clear()

    def test_empty_entity_id_returns_true(self):
        from src.apps.message.subscribers import _rate_limit_acquire
        self.assertTrue(_rate_limit_acquire("node.offline", ""))

    def test_first_acquire_succeeds(self):
        from src.apps.message.subscribers import _rate_limit_acquire
        self.assertTrue(_rate_limit_acquire("node.offline", "uuid-1"))

    def test_second_acquire_fails(self):
        from src.apps.message.subscribers import _rate_limit_acquire
        _rate_limit_acquire("node.offline", "uuid-2")
        self.assertFalse(_rate_limit_acquire("node.offline", "uuid-2"))

    def test_cache_exception_returns_true(self):
        from src.apps.message.subscribers import _rate_limit_acquire
        with patch("src.apps.message.subscribers.cache.add", side_effect=Exception("redis error")):
            self.assertTrue(_rate_limit_acquire("node.offline", "uuid-3"))


class TestOperatorUserIdsForGroup(TestCase):
    """_operator_user_ids_for_group 分支覆盖。"""

    def test_none_group_returns_empty(self):
        from src.apps.message.subscribers import _operator_user_ids_for_group
        self.assertEqual(_operator_user_ids_for_group(None), set())

    def test_group_with_leader(self):
        from src.apps.message.subscribers import _operator_user_ids_for_group
        group = MagicMock()
        group.leader_id = 1
        with patch("src.apps.group.manager.repositories.group_access_repository.GroupAccessRepository._active_policy_q",
                   return_value=MagicMock()), \
             patch("src.apps.group.manager.models.GroupAccessPolicy") as mock_policy:
            mock_policy.objects.filter.return_value.filter.return_value.values_list.return_value = []
            result = _operator_user_ids_for_group(group)
        self.assertIn(1, result)

    def test_group_with_policy_users(self):
        from src.apps.message.subscribers import _operator_user_ids_for_group
        group = MagicMock()
        group.leader_id = None
        with patch("src.apps.group.manager.repositories.group_access_repository.GroupAccessRepository._active_policy_q",
                   return_value=MagicMock()), \
             patch("src.apps.group.manager.models.GroupAccessPolicy") as mock_policy:
            mock_policy.objects.filter.return_value.filter.return_value.values_list.return_value = [2, 3]
            result = _operator_user_ids_for_group(group)
        self.assertIn(2, result)
        self.assertIn(3, result)


class TestSendToUsers(TestCase):
    """_send_to_users 分支覆盖。"""

    def test_successful_sends(self):
        from src.apps.message.subscribers import _send_to_users
        with patch("src.apps.message.subscribers.NotificationService") as mock_ns:
            mock_ns.send_messages_bulk.return_value = 2
            result = _send_to_users(title="t", content="c", user_ids={1, 2})
        self.assertEqual(result, 2)
        mock_ns.send_messages_bulk.assert_called_once()

    def test_send_failure_returns_zero(self):
        from src.apps.message.subscribers import _send_to_users
        with patch("src.apps.message.subscribers.NotificationService") as mock_ns:
            mock_ns.send_messages_bulk.side_effect = Exception("send error")
            result = _send_to_users(title="t", content="c", user_ids={1, 2})
        self.assertEqual(result, 0)

    def test_send_returns_zero(self):
        from src.apps.message.subscribers import _send_to_users
        with patch("src.apps.message.subscribers.NotificationService") as mock_ns:
            mock_ns.send_messages_bulk.return_value = 0
            result = _send_to_users(title="t", content="c", user_ids={1})
        self.assertEqual(result, 0)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestOnNodeOffline(TestCase):
    """_on_node_offline 分支覆盖。"""

    def setUp(self):
        cache.clear()

    def test_no_uuid_returns(self):
        from src.apps.message.subscribers import _on_node_offline
        event = _make_event("node.offline", {"name": "n1"})
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_offline(event)
        mock_send.assert_not_called()

    def test_rate_limited_skips(self):
        from src.apps.message.subscribers import _on_node_offline
        event = _make_event("node.offline", {"uuid": "u1", "name": "n1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=False), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_offline(event)
        mock_send.assert_not_called()

    def test_no_users_skips(self):
        from src.apps.message.subscribers import _on_node_offline
        event = _make_event("node.offline", {"uuid": "u1", "name": "n1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.repositories.group_access_repository.GroupAccessRepository.get_node_groups",
                   return_value=[]), \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value=set()), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_offline(event)
        mock_send.assert_not_called()

    def test_normal_send(self):
        from src.apps.message.subscribers import _on_node_offline
        event = _make_event("node.offline", {"uuid": "u1", "name": "n1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.repositories.group_access_repository.GroupAccessRepository.get_node_groups",
                   return_value=[MagicMock()]), \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value={1, 2}), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_offline(event)
        mock_send.assert_called_once()
        title = mock_send.call_args.kwargs.get("title", "")
        self.assertIn("n1", title)

    def test_no_name_uses_uuid(self):
        from src.apps.message.subscribers import _on_node_offline
        event = _make_event("node.offline", {"uuid": "u1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.repositories.group_access_repository.GroupAccessRepository.get_node_groups",
                   return_value=[MagicMock()]), \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value={1}), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_offline(event)
        mock_send.assert_called_once()
        title = mock_send.call_args.kwargs.get("title", "")
        self.assertIn("u1", title)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestOnClusterTaskRunFinished(TestCase):
    """_on_cluster_task_run_finished 分支覆盖。"""

    def setUp(self):
        cache.clear()

    def test_no_task_uuid_returns(self):
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        event = _make_event("cluster.task.run_finished", {})
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_cluster_task_run_finished(event)
        mock_send.assert_not_called()

    def test_success_no_failed_returns(self):
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        event = _make_event("cluster.task.run_finished", {
            "task_uuid": "t1", "success": True, "failed": 0,
        })
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_cluster_task_run_finished(event)
        mock_send.assert_not_called()

    def test_task_not_found_returns(self):
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        event = _make_event("cluster.task.run_finished", {
            "task_uuid": "t1", "success": False, "failed": 3,
        })
        with patch("src.apps.group.group_task.models.GroupTask") as mock_task_model:
            mock_task_model.objects.select_related.return_value.filter.return_value.first.return_value = None
            with patch("src.apps.message.subscribers._send_to_users") as mock_send:
                _on_cluster_task_run_finished(event)
            mock_send.assert_not_called()

    def test_rate_limited_skips(self):
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        task = MagicMock()
        task.node_group = MagicMock()
        event = _make_event("cluster.task.run_finished", {
            "task_uuid": "t1", "success": False, "failed": 3,
        })
        with patch("src.apps.group.group_task.models.GroupTask") as mock_task_model, \
             patch("src.apps.message.subscribers._rate_limit_acquire", return_value=False), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            mock_task_model.objects.select_related.return_value.filter.return_value.first.return_value = task
            _on_cluster_task_run_finished(event)
        mock_send.assert_not_called()

    def test_normal_send(self):
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        group = MagicMock()
        group.name = "test-group"
        task = MagicMock()
        task.name = "test-task"
        task.node_group = group
        event = _make_event("cluster.task.run_finished", {
            "task_uuid": "t1", "success": False, "failed": 3,
        })
        with patch("src.apps.group.group_task.models.GroupTask") as mock_task_model, \
             patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value={1}), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            mock_task_model.objects.select_related.return_value.filter.return_value.first.return_value = task
            _on_cluster_task_run_finished(event)
        mock_send.assert_called_once()

    def test_no_users_skips(self):
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        task = MagicMock()
        task.node_group = MagicMock()
        event = _make_event("cluster.task.run_finished", {
            "task_uuid": "t1", "success": False, "failed": 3,
        })
        with patch("src.apps.group.group_task.models.GroupTask") as mock_task_model, \
             patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value=set()), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            mock_task_model.objects.select_related.return_value.filter.return_value.first.return_value = task
            _on_cluster_task_run_finished(event)
        mock_send.assert_not_called()


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestOnNodeTagsChanged(TestCase):
    """_on_node_tags_changed 分支覆盖。"""

    def setUp(self):
        cache.clear()

    def test_no_uuid_returns(self):
        from src.apps.message.subscribers import _on_node_tags_changed
        event = _make_event("cluster.node.tags_changed", {})
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_tags_changed(event)
        mock_send.assert_not_called()

    def test_rate_limited_skips(self):
        from src.apps.message.subscribers import _on_node_tags_changed
        event = _make_event("cluster.node.tags_changed", {"uuid": "u1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=False), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_tags_changed(event)
        mock_send.assert_not_called()

    def test_no_dynamic_groups_skips(self):
        from src.apps.message.subscribers import _on_node_tags_changed
        event = _make_event("cluster.node.tags_changed", {"uuid": "u1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.models.Node_Group") as mock_ng:
            mock_ng.objects.filter.return_value.distinct.return_value = []
            with patch("src.apps.message.subscribers._send_to_users") as mock_send:
                _on_node_tags_changed(event)
            mock_send.assert_not_called()

    def test_no_users_skips(self):
        from src.apps.message.subscribers import _on_node_tags_changed
        group = MagicMock()
        group.name = "g1"
        event = _make_event("cluster.node.tags_changed", {"uuid": "u1", "name": "n1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.models.Node_Group") as mock_ng, \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value=set()), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            mock_ng.objects.filter.return_value.distinct.return_value = [group]
            _on_node_tags_changed(event)
        mock_send.assert_not_called()

    def test_normal_send(self):
        from src.apps.message.subscribers import _on_node_tags_changed
        group = MagicMock()
        group.name = "g1"
        event = _make_event("cluster.node.tags_changed", {"uuid": "u1", "name": "n1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.models.Node_Group") as mock_ng, \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value={1}), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            mock_ng.objects.filter.return_value.distinct.return_value = [group]
            _on_node_tags_changed(event)
        mock_send.assert_called_once()
        title = mock_send.call_args.kwargs.get("title", "")
        self.assertIn("n1", title)

    def test_name_fallback_to_node_name(self):
        from src.apps.message.subscribers import _on_node_tags_changed
        group = MagicMock()
        group.name = "g1"
        event = _make_event("cluster.node.tags_changed",
                            {"uuid": "u1", "node_name": "fallback-name"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.models.Node_Group") as mock_ng, \
             patch("src.apps.message.subscribers._operator_user_ids_for_group", return_value={1}), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            mock_ng.objects.filter.return_value.distinct.return_value = [group]
            _on_node_tags_changed(event)
        title = mock_send.call_args.kwargs.get("title", "")
        self.assertIn("fallback-name", title)


class TestRegisterNotificationSubscribers(TestCase):
    """register_notification_subscribers 分支覆盖。"""

    def test_registers_node_offline_on_plugin_bus(self):
        """节点离线由插件总线发布，订阅必须挂在同一总线上。"""
        from src.apps.message.subscribers import (
            _plugin_bus_node_offline,
            register_notification_subscribers,
        )
        from src.apps.plugin.core.event_bus import EventBus

        register_notification_subscribers()
        handlers = [
            item["handler"] for item in EventBus().get_subscribers("node.offline")
        ]
        self.assertIn(_plugin_bus_node_offline, handlers)

    def test_subscribes_cluster_events_on_domain_bus(self):
        """集群任务与标签变更走域事件总线。"""
        from src.apps.core.events.bus import default_event_bus
        from src.apps.group.events import ClusterEventTypes
        from src.apps.message.subscribers import (
            _on_cluster_task_run_finished,
            _on_node_tags_changed,
            register_notification_subscribers,
        )

        register_notification_subscribers()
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

    def test_node_offline_is_not_subscribed_on_domain_bus(self):
        """生产没有代码在域总线上发 node.offline，双挂会导致重复通知。"""
        from src.apps.core.events.bus import default_event_bus
        from src.apps.message.subscribers import _on_node_offline

        self.assertNotIn(
            _on_node_offline,
            default_event_bus._subscribers.get("node.offline", []),
        )
