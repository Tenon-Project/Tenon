"""集群定时任务计划下发的 Guard 接入测试。"""
from __future__ import annotations

from unittest.mock import Mock, patch

from django.utils import timezone

from src.apps.core.guard.contracts import Outcome, SubmitResult
from src.apps.group.group_task.models import GroupTask
from src.apps.group.group_task.services import schedule_guard
from src.tests.base import BaseTestCase
from src.util.cache_keys import CACHE_PREFIX_GROUP_TASK_OWNER_SWEEP


class GroupTaskScheduleGuardTests(BaseTestCase):
    """集群定时任务计划下发 Guard 接入测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group("schedule-guard-group")

    def _make_task(self, name: str = "schedule-task", *, enable: bool = True) -> GroupTask:
        """创建测试用集群定时任务。"""
        return GroupTask.objects.create(
            name=name,
            node_group=self.group,
            exec_type="interval",
            interval=300,
            command="echo hello",
            enable=enable,
            owner=self.admin_user,
        )

    def _submit_result(self, outcome: Outcome, status: str = "challenged") -> SubmitResult:
        """构建 Guard 提交结果对象。"""
        return SubmitResult(
            outcome=outcome,
            guard_id="11111111-1111-1111-1111-111111111111",
            status=status,
        )

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    @patch("src.apps.group.group_task.services.schedule_guard.GuardEntry")
    def test_pending_confirmation_does_not_push(self, entry_cls, change):
        """个人预设下高风险确认挂起，节点不得提前收到计划。"""
        task = self._make_task()
        entry_cls.return_value.submit.return_value = self._submit_result(
            Outcome.CONFIRM
        )
        result = schedule_guard.submit_schedule_change(
            task, requested_by_user_id=self.admin_user.id
        )

        self.assertEqual(result["status"], "pending")
        change.assert_not_called()
        task.refresh_from_db()
        self.assertTrue(task.enable)

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    @patch("src.apps.group.group_task.services.schedule_guard.GuardEntry")
    def test_pass_pushes_snapshot_immediately(self, entry_cls, change):
        """预授权命中时直接下发，载荷来自签名快照。"""
        task = self._make_task()
        entry_cls.return_value.submit.return_value = self._submit_result(
            Outcome.PASS, status="pass"
        )
        result = schedule_guard.submit_schedule_change(
            task, requested_by_user_id=self.admin_user.id
        )

        self.assertEqual(result["status"], "pushed")
        change.assert_called_once()
        group, data = change.call_args.args
        self.assertEqual(group.id, self.group.id)
        self.assertEqual(data["action"], "add")
        self.assertEqual(data["data"]["uuid"], str(task.uuid))
        self.assertEqual(data["data"]["shell"], "echo hello")
        self.assertEqual(data["data"]["time"], 300.0)

    @patch("src.apps.message.services.notification_service.NotificationService.send_notification_request")
    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    @patch("src.apps.group.group_task.services.schedule_guard.GuardEntry")
    def test_invalid_owner_suspends_without_push(self, entry_cls, change, notify):
        """负责人被禁用时任务暂停、移除旧计划并通知管理员。"""
        disabled = self.create_user("disabled-owner", disable=True)
        task = self._make_task()
        task.owner = disabled
        task.save(update_fields=["owner"])
        result = schedule_guard.submit_schedule_change(
            task, requested_by_user_id=self.admin_user.id
        )

        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], schedule_guard.OWNER_INVALID_REASON)
        entry_cls.return_value.submit.assert_not_called()
        task.refresh_from_db()
        self.assertFalse(task.enable)
        self.assertEqual(task.suspend_reason, schedule_guard.OWNER_INVALID_REASON)
        self.assertEqual(change.call_args.args[1]["action"], "remove")
        notify.assert_called_once()

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_invalidation_detects_content_drift(self, change):
        """任务内容改变后旧快照必须失效。"""
        task = self._make_task()
        payload = schedule_guard.build_schedule_payload(
            task, requested_by_user_id=self.admin_user.id
        )
        verdict = schedule_guard.schedule_payload_invalidation(payload)
        self.assertTrue(verdict.valid)

        task.command = "echo changed"
        task.schedule_version = int(task.schedule_version) + 1
        task.save(update_fields=["command", "schedule_version"])
        verdict = schedule_guard.schedule_payload_invalidation(payload)
        self.assertFalse(verdict.valid)
        self.assertEqual(verdict.reason, "task_changed")

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_execute_pushes_after_confirmation(self, change):
        """确认通过后的执行器按快照下发。"""
        task = self._make_task()
        payload = schedule_guard.build_schedule_payload(
            task, requested_by_user_id=self.admin_user.id
        )
        schedule_guard.push_schedule_payload(payload)

        change.assert_called_once()
        data = change.call_args.args[1]
        self.assertEqual(data["action"], "add")
        self.assertEqual(data["data"]["uuid"], str(task.uuid))

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_execute_rejects_disabled_task(self, change):
        """执行前任务已被禁用则拒绝下发。"""
        task = self._make_task()
        payload = schedule_guard.build_schedule_payload(
            task, requested_by_user_id=self.admin_user.id
        )
        task.enable = False
        task.save(update_fields=["enable"])
        with self.assertRaises(schedule_guard.SchedulePushError) as raised:
            schedule_guard.push_schedule_payload(payload)
        self.assertEqual(raised.exception.code, "task_disabled")
        change.assert_not_called()

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_terminal_rejection_suspends_task(self, change):
        """确认被拒后任务收敛为暂停，旧计划被移除。"""
        task = self._make_task()
        payload = schedule_guard.build_schedule_payload(
            task, requested_by_user_id=self.admin_user.id
        )
        schedule_guard.handle_schedule_terminal("rejected", payload)

        task.refresh_from_db()
        self.assertFalse(task.enable)
        self.assertEqual(
            task.suspend_reason, schedule_guard.SCHEDULE_NOT_APPROVED_REASON
        )
        self.assertEqual(change.call_args.args[1]["action"], "remove")

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_sweep_advances_over_all_tasks(self, change):
        """负责人巡检按游标覆盖全部任务，不只扫第一页。"""
        disabled = self.create_user("disabled-owner-2", disable=True)
        tasks = []
        for index in range(3):
            task = self._make_task(name=f"sweep-task-{index}")
            task.owner = disabled
            task.save(update_fields=["owner"])
            tasks.append(task)

        cache_key = f"{CACHE_PREFIX_GROUP_TASK_OWNER_SWEEP}cursor"
        first = schedule_guard.sweep_task_owner_validity(limit=2)
        self.assertGreaterEqual(first["suspended"], 1)
        self.assertTrue(schedule_guard.cache.get(cache_key))
        second = schedule_guard.sweep_task_owner_validity(limit=2)
        self.assertGreaterEqual(second["suspended"], 1)

        for task in tasks:
            task.refresh_from_db()
            self.assertFalse(task.enable)
            self.assertEqual(task.suspend_reason, schedule_guard.OWNER_INVALID_REASON)

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_hash_distinguishes_schedule_fields(self, change):
        """快照指纹覆盖调度时间与周期，避免近似内容复用旧确认。"""
        task = self._make_task()
        before = schedule_guard.schedule_snapshot_hash(task)
        task.interval = 600
        task.save(update_fields=["interval"])
        after = schedule_guard.schedule_snapshot_hash(task)
        self.assertNotEqual(before, after)
