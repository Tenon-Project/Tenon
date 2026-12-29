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
8. _async_db_safe: 同步上下文内联执行; 异步上下文切工作线程执行且该线程无事件循环;
   异常透传
9. 降级/恢复通知异步安全回归: 调度器恢复任务在事件循环内 mark_ok 发布事件时，
   订阅者同步 ORM 曾触发 SynchronousOnlyOperation 被发布方吞掉导致通知丢失；
   修复后 tdengine/s3 的 degraded/recovered 在异步上下文必须正常落库通知
"""
import asyncio
import threading
from datetime import datetime
from unittest.mock import patch, MagicMock

from django.test import TestCase, TransactionTestCase, override_settings
from django.core.cache import cache

from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.events import DomainEvent


def _make_event(event_type, payload, actor=None):
    """构造一条指定类型与载荷的域事件。"""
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
        """清空缓存，保证限流键从零开始。"""
        cache.clear()

    def test_empty_entity_id_returns_true(self):
        """entity_id 为空时不限流，直接放行。"""
        from src.apps.message.subscribers import _rate_limit_acquire
        self.assertTrue(_rate_limit_acquire("node.offline", ""))

    def test_first_acquire_succeeds(self):
        """首次占用限流窗口成功。"""
        from src.apps.message.subscribers import _rate_limit_acquire
        self.assertTrue(_rate_limit_acquire("node.offline", "uuid-1"))

    def test_second_acquire_fails(self):
        """同一 entity 在窗口内重复占用失败。"""
        from src.apps.message.subscribers import _rate_limit_acquire
        _rate_limit_acquire("node.offline", "uuid-2")
        self.assertFalse(_rate_limit_acquire("node.offline", "uuid-2"))

    def test_cache_exception_returns_true(self):
        """缓存异常时放行，不因限流组件故障丢通知。"""
        from src.apps.message.subscribers import _rate_limit_acquire
        with patch("src.apps.message.subscribers.cache.add", side_effect=Exception("redis error")):
            self.assertTrue(_rate_limit_acquire("node.offline", "uuid-3"))


class TestOperatorUserIdsForGroup(TestCase):
    """_operator_user_ids_for_group 分支覆盖。"""

    def test_none_group_returns_empty(self):
        """组为 None 时返回空操作人集合。"""
        from src.apps.message.subscribers import _operator_user_ids_for_group
        self.assertEqual(_operator_user_ids_for_group(None), set())

    def test_group_with_leader(self):
        """存在组长时把组长纳入操作人集合。"""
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
        """无组长时改由访问策略的用户列表提供操作人。"""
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
        """发送成功时返回送达计数。"""
        from src.apps.message.subscribers import _send_to_users
        with patch("src.apps.message.subscribers.NotificationService") as mock_ns:
            mock_ns.send_messages_bulk.return_value = 2
            result = _send_to_users(title="t", content="c", user_ids={1, 2})
        self.assertEqual(result, 2)
        mock_ns.send_messages_bulk.assert_called_once()

    def test_send_failure_returns_zero(self):
        """发送抛异常时返回 0，不向上传播。"""
        from src.apps.message.subscribers import _send_to_users
        with patch("src.apps.message.subscribers.NotificationService") as mock_ns:
            mock_ns.send_messages_bulk.side_effect = Exception("send error")
            result = _send_to_users(title="t", content="c", user_ids={1, 2})
        self.assertEqual(result, 0)

    def test_send_returns_zero(self):
        """下游返回 0 时原样透传 0。"""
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
        """清空缓存，保证限流键从零开始。"""
        cache.clear()

    def test_no_uuid_returns(self):
        """事件缺少节点 uuid 时直接返回，不发送通知。"""
        from src.apps.message.subscribers import _on_node_offline
        event = _make_event("node.offline", {"name": "n1"})
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_offline(event)
        mock_send.assert_not_called()

    def test_rate_limited_skips(self):
        """被限流时跳过本次通知。"""
        from src.apps.message.subscribers import _on_node_offline
        event = _make_event("node.offline", {"uuid": "u1", "name": "n1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=False), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_offline(event)
        mock_send.assert_not_called()

    def test_no_users_skips(self):
        """找不到任何接收人时跳过发送。"""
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
        """正常路径下发送通知，标题含节点名。"""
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
        """缺少节点名时标题回落到 uuid。"""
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
        """清空缓存，保证限流键从零开始。"""
        cache.clear()

    def test_no_task_uuid_returns(self):
        """事件缺少 task_uuid 时直接返回。"""
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        event = _make_event("cluster.task.run_finished", {})
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_cluster_task_run_finished(event)
        mock_send.assert_not_called()

    def test_success_no_failed_returns(self):
        """任务成功且无失败节点时不发通知。"""
        from src.apps.message.subscribers import _on_cluster_task_run_finished
        event = _make_event("cluster.task.run_finished", {
            "task_uuid": "t1", "success": True, "failed": 0,
        })
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_cluster_task_run_finished(event)
        mock_send.assert_not_called()

    def test_task_not_found_returns(self):
        """任务记录已不存在时直接返回。"""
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
        """被限流时跳过本次通知。"""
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
        """有失败节点且存在接收人时发送通知。"""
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
        """操作人集合为空时跳过发送。"""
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
        """清空缓存，保证限流键从零开始。"""
        cache.clear()

    def test_no_uuid_returns(self):
        """事件缺少节点 uuid 时直接返回。"""
        from src.apps.message.subscribers import _on_node_tags_changed
        event = _make_event("cluster.node.tags_changed", {})
        with patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_tags_changed(event)
        mock_send.assert_not_called()

    def test_rate_limited_skips(self):
        """被限流时跳过本次通知。"""
        from src.apps.message.subscribers import _on_node_tags_changed
        event = _make_event("cluster.node.tags_changed", {"uuid": "u1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=False), \
             patch("src.apps.message.subscribers._send_to_users") as mock_send:
            _on_node_tags_changed(event)
        mock_send.assert_not_called()

    def test_no_dynamic_groups_skips(self):
        """没有节点落入任何动态规则组时跳过发送。"""
        from src.apps.message.subscribers import _on_node_tags_changed
        event = _make_event("cluster.node.tags_changed", {"uuid": "u1"})
        with patch("src.apps.message.subscribers._rate_limit_acquire", return_value=True), \
             patch("src.apps.group.manager.models.Node_Group") as mock_ng:
            mock_ng.objects.filter.return_value.distinct.return_value = []
            with patch("src.apps.message.subscribers._send_to_users") as mock_send:
                _on_node_tags_changed(event)
            mock_send.assert_not_called()

    def test_no_users_skips(self):
        """操作人集合为空时跳过发送。"""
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
        """正常路径下发送通知，标题含节点名。"""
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
        """缺少 name 字段时标题回落到 node_name。"""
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


class TestAsyncDbSafe(TestCase):
    """_async_db_safe 装饰器语义覆盖。"""

    def test_sync_context_runs_inline(self):
        """无运行中事件循环时同步内联执行，不切线程。"""
        from src.apps.message.subscribers import _async_db_safe

        main_tid = threading.get_ident()
        seen: dict = {}

        @_async_db_safe
        def fn(event):
            """记录执行线程并返回固定值。"""
            seen["tid"] = threading.get_ident()
            return 42

        self.assertEqual(fn(None), 42)
        self.assertEqual(seen["tid"], main_tid)

    def test_async_context_runs_in_worker_thread_without_loop(self):
        """事件循环内调用时整体切到工作线程，且工作线程无运行中事件循环。"""
        from src.apps.message.subscribers import _async_db_safe

        main_tid = threading.get_ident()
        seen: dict = {}

        @_async_db_safe
        def fn(event):
            """记录执行线程与工作线程是否存在事件循环。"""
            seen["tid"] = threading.get_ident()
            try:
                asyncio.get_running_loop()
                seen["has_loop"] = True
            except RuntimeError:
                seen["has_loop"] = False
            return "ok"

        async def runner():
            """在事件循环内调用被装饰的 fn。"""
            return fn(None)

        self.assertEqual(asyncio.run(runner()), "ok")
        self.assertNotEqual(seen["tid"], main_tid)
        self.assertFalse(seen["has_loop"])

    def test_async_context_propagates_exception(self):
        """工作线程内的异常必须透传给发布方，不得被吞掉。"""
        from src.apps.message.subscribers import _async_db_safe

        @_async_db_safe
        def fn(event):
            """故意抛出异常以验证透传。"""
            raise ValueError("subscriber-boom")

        async def runner():
            """在事件循环内调用会抛异常的 fn。"""
            fn(None)

        with self.assertRaises(ValueError):
            asyncio.run(runner())

    def test_worker_pool_is_bounded_and_reused(self):
        """线程池有界且进程级复用，防止高频事件下线程膨胀。"""
        from src.apps.message import subscribers

        pool = subscribers._db_worker_pool()
        self.assertIs(pool, subscribers._db_worker_pool())
        self.assertLessEqual(pool._max_workers, 8)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
)
class TestStateNotificationAsyncSafety(TransactionTestCase):
    """降级/恢复通知在异步发布上下文中的落库回归（E82）。

    生产链路：tdengine.recovery_migrate 的 recover_batch（async）→ mark_ok →
    _publish_state_event → 订阅者同步 ORM。事件循环线程执行同步 ORM 触发
    SynchronousOnlyOperation，被发布方 try/except + Log.debug 吞掉，恢复通知
    静默丢失（2026-12-13 A16 实测）。修复：订阅者入口经 _async_db_safe 切到
    无异步标记的工作线程执行。

    用 TransactionTestCase 而非 TestCase：TestCase 把用例包在事务里，工作线程
    的新数据库连接看不到未提交的 fixture 行；生产数据是已提交的，这里必须
    以已提交数据复现。
    """

    def setUp(self):
        """建立超管权限组与一名超级管理员用户。"""
        import uuid

        from src.apps.permission_manager.models import (
            PermissionGroup,
            UserGroupMembership,
        )
        from src.apps.user_manager.models import User

        group = PermissionGroup.objects.create(key="super_admin", name="超级管理员")
        self.user = User.objects.create(
            userName="async-notify-admin",
            password="hash-not-used",
            passwordSalt=uuid.uuid4().hex,
        )
        UserGroupMembership.objects.create(user=self.user, group=group)

    def _clear_rate_key(self, event_type: str, entity_id: str) -> None:
        """删除指定事件与实体的限流键，避免跨用例互相干扰。"""
        from src.util.cache_keys import CACHE_PREFIX_NOTIFICATION_RATE_LIMIT

        cache.delete(f"{CACHE_PREFIX_NOTIFICATION_RATE_LIMIT}{event_type}:{entity_id}")

    def _publish_in_async_context(self, handler, event) -> None:
        """复现调度器事件循环内同步发布事件的调用形态。"""

        async def runner():
            """在事件循环内同步调用订阅处理器。"""
            handler(event)

        asyncio.run(runner())

    def test_tdengine_recovered_in_async_context_creates_message(self):
        """异步上下文中发布的 TDengine 恢复事件必须正常落库通知。"""
        from src.apps.message.models import Message, UserMessage
        from src.apps.message.subscribers import _on_tdengine_state_changed
        from src.apps.tdengine.degradation import TDENGINE_EVENT_RECOVERED

        self._clear_rate_key(TDENGINE_EVENT_RECOVERED, "tdengine")
        event = _make_event(TDENGINE_EVENT_RECOVERED, {})
        self._publish_in_async_context(_on_tdengine_state_changed, event)

        message = Message.objects.filter(
            template_key="system.tdengine_recovered"
        ).first()
        self.assertIsNotNone(
            message, "TDengine 恢复通知未落库（异步上下文订阅者未切工作线程？）"
        )
        self.assertEqual(message.level, "success")
        self.assertTrue(
            UserMessage.objects.filter(user_id=self.user.id, message=message).exists(),
            "超管未收到 TDengine 恢复通知",
        )

    def test_tdengine_recovered_in_sync_context_creates_message(self):
        """同步上下文（API 请求线程发布）回归：修复不得破坏原路径。"""
        from src.apps.message.models import Message
        from src.apps.message.subscribers import _on_tdengine_state_changed
        from src.apps.tdengine.degradation import TDENGINE_EVENT_RECOVERED

        self._clear_rate_key(TDENGINE_EVENT_RECOVERED, "tdengine")
        _on_tdengine_state_changed(_make_event(TDENGINE_EVENT_RECOVERED, {}))

        self.assertTrue(
            Message.objects.filter(template_key="system.tdengine_recovered").exists(),
            "同步上下文 TDengine 恢复通知未落库",
        )

    def test_tdengine_degraded_in_async_context_creates_message(self):
        """异步上下文中发布的 TDengine 降级事件落库为 warning 级并带原因。"""
        from src.apps.message.models import Message
        from src.apps.message.subscribers import _on_tdengine_state_changed
        from src.apps.tdengine.degradation import TDENGINE_EVENT_DEGRADED

        self._clear_rate_key(TDENGINE_EVENT_DEGRADED, "tdengine")
        event = _make_event(TDENGINE_EVENT_DEGRADED, {"reason": "rest_api_timeout"})
        self._publish_in_async_context(_on_tdengine_state_changed, event)

        message = Message.objects.filter(
            template_key="system.tdengine_degraded"
        ).first()
        self.assertIsNotNone(message, "TDengine 降级通知未落库")
        self.assertEqual(message.level, "warning")
        self.assertIn("rest_api_timeout", message.content)

    def test_s3_recovered_in_async_context_creates_message(self):
        """异步上下文中发布的对象存储恢复事件正常落库并送达超管。"""
        from src.apps.message.models import Message, UserMessage
        from src.apps.message.subscribers import _on_s3_state_changed
        from src.apps.s3_storage.state import S3_EVENT_RECOVERED

        self._clear_rate_key(S3_EVENT_RECOVERED, "s3")
        event = _make_event(S3_EVENT_RECOVERED, {})
        self._publish_in_async_context(_on_s3_state_changed, event)

        message = Message.objects.filter(
            template_key="system.s3_recovered"
        ).first()
        self.assertIsNotNone(message, "S3 恢复通知未落库")
        self.assertEqual(message.level, "success")
        self.assertTrue(
            UserMessage.objects.filter(user_id=self.user.id, message=message).exists(),
            "超管未收到 S3 恢复通知",
        )

    def test_async_context_without_superuser_creates_nothing(self):
        """无超管成员时不发送（不依赖缓存键，验证查询路径在异步上下文可执行）。"""
        from src.apps.message.models import Message
        from src.apps.message.subscribers import _on_tdengine_state_changed
        from src.apps.permission_manager.models import UserGroupMembership
        from src.apps.tdengine.degradation import TDENGINE_EVENT_RECOVERED

        UserGroupMembership.objects.all().delete()
        self._clear_rate_key(TDENGINE_EVENT_RECOVERED, "tdengine")
        event = _make_event(TDENGINE_EVENT_RECOVERED, {})
        self._publish_in_async_context(_on_tdengine_state_changed, event)

        self.assertFalse(
            Message.objects.filter(template_key="system.tdengine_recovered").exists()
        )


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class TestPluginLoadFailedNotification(TransactionTestCase):
    """插件加载失败通知的送达范围与内容脱敏。"""

    def setUp(self):
        """构造超管、过期成员、限定作用域成员与禁用用户，并注册订阅者。"""
        import uuid
        from django.utils import timezone
        from datetime import timedelta
        from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
        from src.apps.user_manager.models import User
        from src.apps.message.subscribers import register_notification_subscribers

        cache.clear()
        group, _ = PermissionGroup.objects.get_or_create(key="super_admin", defaults={"name": "超级管理员"})
        self.admin = User.objects.create(userName="plugin-alert-admin", password="test", passwordSalt=uuid.uuid4().hex)
        self.outsider = User.objects.create(userName="plugin-alert-outsider", password="test", passwordSalt=uuid.uuid4().hex)
        expired = User.objects.create(userName="plugin-alert-expired", password="test", passwordSalt=uuid.uuid4().hex)
        scoped = User.objects.create(userName="plugin-alert-scoped", password="test", passwordSalt=uuid.uuid4().hex)
        disabled = User.objects.create(userName="plugin-alert-disabled", password="test", passwordSalt=uuid.uuid4().hex, disable=True)
        UserGroupMembership.objects.create(user=self.admin, group=group)
        UserGroupMembership.objects.create(user=expired, group=group, expires_at=timezone.now()-timedelta(seconds=1))
        UserGroupMembership.objects.create(user=scoped, group=group, contexts={"cluster": "fixture"}, context_hash="scoped-fixture")
        UserGroupMembership.objects.create(user=disabled, group=group)
        register_notification_subscribers()

    def tearDown(self):
        """清空缓存，避免限流键影响后续用例。"""
        cache.clear()

    def test_real_permission_failure_bus_and_message_delivery(self):
        """真实权限校验失败经插件总线只产生一条通知，且仅送达有效超管。"""
        from src.apps.message.models import Message, UserMessage
        from src.apps.plugin.core.manager import PluginManager, PermissionNotApprovedError
        from src.apps.plugin.models import Plugin

        plugin_id = "fixture-plugin-alert"
        Plugin.objects.create(name=plugin_id, directory_name=plugin_id, status="enabled", approved_permissions=[])
        with self.assertRaises(PermissionNotApprovedError) as error:
            PluginManager()._assert_permissions_approved(plugin_id, ["scm.provider.use"])

        PluginManager._publish_load_failed_event(plugin_id, error.exception)
        PluginManager._publish_load_failed_event(plugin_id, error.exception)
        messages = Message.objects.filter(source="plugin_runtime")
        self.assertEqual(messages.count(), 1)
        message = messages.get()
        self.assertEqual(message.level, "error")
        self.assertEqual(message.link_url, "/plugins")
        self.assertEqual(message.link_label, "查看插件管理")
        self.assertIn(plugin_id, message.title)
        self.assertIn("必要权限未审批", message.content)
        self.assertEqual(set(UserMessage.objects.filter(message=message).values_list("user_id", flat=True)), {self.admin.id})

    def test_untrusted_exception_never_reaches_message(self):
        """不可信异常文本中的凭据与内网主机名不得进入站内信内容。"""
        from src.apps.message.models import Message
        from src.apps.plugin.core.manager import PluginManager

        sensitive = "https://user:fixture-secret@internal.example/api?token=private-fixture"
        PluginManager._publish_load_failed_event("fixture-load-exception", RuntimeError(sensitive))
        message = Message.objects.get(source="plugin_runtime")
        self.assertIn("加载时发生错误", message.content)
        for value in ("fixture-secret", "internal.example", "private-fixture"):
            self.assertNotIn(value, message.content)
