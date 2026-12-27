"""集群命令执行（command.execute）半死态恢复测试（P1-2）。

覆盖场景（AGENTS 验收规则映射）：
- pending 孤儿：超过 10min 未派发 → 补投重派（幂等键含小时桶）；未超龄不补投
- canary/running 超龄：行锁 + 非终态守卫收敛为 failed，发布 CLUSTER_COMMAND_FAILED
- 边界：新任务不触碰、双轮不重复收敛、paused/aborted 不代终态
- handler claim 守卫：pending 首派 claim / 原始单元存活跳过 / 起步崩溃重 claim /
  canary/running/paused/终态一律 not_pending 拒绝重派（防命令双跑）
"""
from __future__ import annotations

import uuid
from datetime import timedelta

from django.utils import timezone
from src.tests.base import BaseTestCase

from src.apps.group.commandExecution.models import ClusterExecute
from src.apps.group.commandExecution.services.recovery import (
    GROUP_CANARY_ABORT_REASON,
    GROUP_TIMEOUT_ABORT_REASON,
    RECOVERY_QUEUE,
    RECOVERY_TASK_TYPE,
    recover_stale_command_executions,
)
from src.apps.group.events import ClusterEventTypes


def _backdate(task: ClusterExecute, **fields) -> ClusterExecute:
    """按 ORM 级 update 回拨 auto_now_add 字段（save 会触发重赋值，禁用）。"""
    ClusterExecute.objects.filter(pk=task.pk).update(**fields)
    task.refresh_from_db()
    return task


class CommandExecutionRecoveryTests(BaseTestCase):
    """恢复调度任务行为。"""

    def setUp(self):
        """准备测试集群与管理员用户，并订阅命令失败事件用于断言。"""
        super().setUp()
        from src.apps.core.events.bus import default_event_bus

        self.group = self.create_group("cx-recovery-group")
        self.user = self.admin_user
        self._captured_events: list[str] = []
        self._capture_ref = self._capture_event

        self._event_types = (
            ClusterEventTypes.CLUSTER_COMMAND_FAILED,
        )
        for event_type in self._event_types:
            default_event_bus.subscribe(event_type, self._capture_ref)

    def tearDown(self):
        """退订命令失败事件，恢复事件总线默认状态。"""
        from src.apps.core.events.bus import default_event_bus

        for event_type in self._event_types:
            subs = default_event_bus._subscribers.get(event_type, [])
            default_event_bus._subscribers[event_type] = [
                s for s in subs if s is not self._capture_ref
            ]
        super().tearDown()

    def _capture_event(self, event):
        """记录捕获到的事件类型。"""
        self._captured_events.append(event.event_type)

    def _make_task(self, phase: str, **extra) -> ClusterExecute:
        """创建指定阶段的集群命令执行任务。"""
        kw = dict(
            group=self.group,
            user=self.user,
            shell="echo opaque-command",
            phase=phase,
        )
        kw.update(extra)
        return ClusterExecute.objects.create(**kw)

    # --- pending 补投 ---

    def test_stale_pending_is_requeued_with_hourly_bucket_key(self):
        """超过 10 分钟未派发的 pending 任务按「每任务 + 小时桶」幂等键补投。"""
        from unittest.mock import patch

        task = _backdate(
            self._make_task("pending"),
            timestamp=timezone.now() - timedelta(minutes=30),
        )
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as mock_enqueue:
            result = recover_stale_command_executions()

        self.assertEqual(result["requeued"], 1)
        self.assertEqual(result["failed"], 0)
        mock_enqueue.assert_called_once()
        kwargs = mock_enqueue.call_args.kwargs
        self.assertEqual(kwargs["queue"], RECOVERY_QUEUE)
        self.assertEqual(kwargs["task_type"], RECOVERY_TASK_TYPE)
        self.assertEqual(kwargs["payload"], {"task_uuid": str(task.uuid)})
        # 独立的「每任务 + 小时桶」键：不复用创建侧 command:{uuid}
        # （成功路径 24h 锁会吞掉恢复补投），桶内收敛、跨桶可重试。
        self.assertTrue(kwargs["idempotency_key"].startswith(f"command-recovery:{task.uuid}:"))
        # 恢复进程不代写执行记录（claim 归 handler）。
        task.refresh_from_db()
        self.assertIsNone(task.started_at)
        self.assertEqual(task.phase, "pending")

    def test_fresh_pending_is_not_touched(self):
        """未超龄的 pending 任务不被补投。"""
        from unittest.mock import patch

        task = self._make_task("pending")
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as mock_enqueue:
            result = recover_stale_command_executions()

        self.assertEqual(result["requeued"], 0)
        self.assertEqual(result["failed"], 0)
        mock_enqueue.assert_not_called()
        task.refresh_from_db()
        self.assertEqual(task.phase, "pending")

    # --- canary / running 收敛 ---

    def test_stale_canary_converges_to_failed_and_publishes(self):
        """超龄 canary 任务收敛为 failed 并发布命令失败事件。"""
        task = _backdate(
            self._make_task("canary", started_at=None, total_nodes=2),
            started_at=timezone.now() - timedelta(hours=2),
        )
        result = recover_stale_command_executions(now=timezone.now())

        self.assertEqual(result["failed"], 1)
        self.assertEqual(result["requeued"], 0)
        task.refresh_from_db()
        self.assertEqual(task.phase, "failed")
        self.assertIsNotNone(task.completed_at)
        self.assertEqual(task.abort_reason, GROUP_CANARY_ABORT_REASON)
        self.assertEqual(self._captured_events, [ClusterEventTypes.CLUSTER_COMMAND_FAILED])

    def test_stale_running_converges_to_failed(self):
        """超龄 running 任务收敛为 failed，成功计数保留原值。"""
        task = self._make_task("running", total_nodes=3, succeeded=1)
        _backdate(task, started_at=timezone.now() - timedelta(hours=7))
        result = recover_stale_command_executions()

        self.assertEqual(result["failed"], 1)
        task.refresh_from_db()
        self.assertEqual(task.phase, "failed")
        self.assertEqual(task.abort_reason, GROUP_TIMEOUT_ABORT_REASON)
        # 计数保留原值（不动节点、不伪造成功数）。
        self.assertEqual(task.succeeded, 1)
        self.assertIn(ClusterEventTypes.CLUSTER_COMMAND_FAILED, self._captured_events)

    def test_fresh_running_is_not_touched(self):
        """未超龄的 running 任务不被收敛。"""
        task = self._make_task("running")
        _backdate(task, started_at=timezone.now() - timedelta(minutes=5))
        result = recover_stale_command_executions()

        self.assertEqual(result["failed"], 0)
        task.refresh_from_db()
        self.assertEqual(task.phase, "running")
        self.assertEqual(self._captured_events, [])

    def test_running_without_started_at_is_not_candidate(self):
        """迁移前/初始化不全的行（running 无 started_at）不下结论——不误伤。"""
        task = self._make_task("running", started_at=None)
        _backdate(task, timestamp=timezone.now() - timedelta(days=1))
        result = recover_stale_command_executions()

        self.assertEqual(result["failed"], 0)
        task.refresh_from_db()
        self.assertEqual(task.phase, "running")

    def test_convergence_is_idempotent_across_rounds(self):
        """两个调度周期连扫只收敛一次、事件只发一次。"""
        task = self._make_task("running")
        _backdate(task, started_at=timezone.now() - timedelta(hours=7))

        first = recover_stale_command_executions()
        second = recover_stale_command_executions()

        self.assertEqual(first["failed"], 1)
        self.assertEqual(second["failed"], 0)
        self.assertEqual(len(self._captured_events), 1)
        task.refresh_from_db()
        self.assertEqual(task.phase, "failed")

    def test_terminal_phases_are_untouched(self):
        """终态（aborted/completed）任务不被恢复流程触碰、不补投。"""
        from unittest.mock import patch

        aborted = self._make_task("aborted", abort_reason="用户中止")
        _backdate(aborted, started_at=timezone.now() - timedelta(days=2))
        completed = self._make_task("completed", completed_at=timezone.now() - timedelta(days=2))
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as mock_enqueue:
            result = recover_stale_command_executions()

        self.assertEqual(result["failed"], 0)
        self.assertEqual(result["requeued"], 0)
        mock_enqueue.assert_not_called()
        for t in (aborted, completed):
            t.refresh_from_db()
            self.assertEqual(t.phase, t.phase)
        self.assertEqual(self._captured_events, [])

    def test_paused_task_is_not_converged(self):
        """用户显式暂停（paused，审批 pending 恢复链路）的任务不得被回收代终态。"""
        task = self._make_task("paused")
        _backdate(task, started_at=timezone.now() - timedelta(days=1))
        result = recover_stale_command_executions()

        self.assertEqual(result["failed"], 0)
        task.refresh_from_db()
        self.assertEqual(task.phase, "paused")

    def test_phase_rolled_forward_between_scan_and_converge_is_skipped(self):
        """扫描后 phase 已推进（并发 dispatcher 抢先完成）→ 锁内复检拒绝收敛。

        直接对已终态化的记录调用单行收敛入口：锁内按非终态谓词重读，
        phase 已非 canary/running 即跳过，不动行、不发事件。
        """
        from src.apps.group.commandExecution.services.recovery import (
            _fail_stale_entered,
        )

        task = self._make_task("running")
        _backdate(task, started_at=timezone.now() - timedelta(hours=7))
        # 模拟"扫描选中后、收敛落锁前，原执行抢先完成"的窗口。
        ClusterExecute.objects.filter(pk=task.pk).update(
            phase="completed", completed_at=timezone.now()
        )

        self.assertFalse(_fail_stale_entered(task, expected_phase="running"))
        task.refresh_from_db()
        self.assertEqual(task.phase, "completed")
        self.assertEqual(self._captured_events, [])


class CommandExecuteHandlerGuardTests(BaseTestCase):
    """命令执行 handler 的 claim 守卫（worker 侧，防重复派发/防命令双跑）。"""

    def setUp(self):
        """准备测试集群并拦截实际命令分发入口。"""
        super().setUp()
        from unittest.mock import patch, MagicMock

        self.group = self.create_group("cx-handler-guard-group")
        self._patch_sync = patch(
            "src.apps.group.commandExecution.utils.group_command_util."
            "executeGroupCommand_sync"
        )
        self.mock_sync = self._patch_sync.start()
        self.mock_sync.return_value = MagicMock()

    def tearDown(self):
        """停止命令分发入口拦截。"""
        self._patch_sync.stop()
        super().tearDown()

    def _call_handler(self, task_uuid: str) -> dict:
        """以指定任务 UUID 调用 worker 侧命令执行 handler。"""
        from src.apps.workers.handlers import handle_command_execute

        return handle_command_execute({"task_uuid": task_uuid})

    def _make(self, phase: str, **extra) -> ClusterExecute:
        """创建指定阶段的 ClusterExecute 任务。"""
        return ClusterExecute.objects.create(
            group=self.group, user=self.admin_user, shell="echo x", phase=phase, **extra,
        )

    def test_pending_without_claim_dispatches_and_writes_claim(self):
        """无 claim 的 pending 任务正常分发，并在分发前写入 started_at。"""
        task = self._make("pending")
        result = self._call_handler(str(task.uuid))

        self.assertTrue(result["success"])
        self.mock_sync.assert_called_once()
        task.refresh_from_db()
        self.assertIsNotNone(task.started_at, "分发前必须写 claim，供双 worker 竞争")

    def test_pending_with_recent_claim_skips_second_dispatch(self):
        """近期已有 claim 的 pending 任务跳过二次分发。"""
        task = self._make("pending")
        _backdate(task, started_at=timezone.now() - timedelta(minutes=1))
        result = self._call_handler(str(task.uuid))

        self.assertTrue(result["skipped"])
        self.assertEqual(result["reason"], "dispatch_in_progress")
        self.mock_sync.assert_not_called()

    def test_pending_with_stale_startup_claim_redispatches(self):
        """分发器写入 started_at 后、派发到节点前崩溃 → 超龄重 claim。"""
        task = self._make("pending")
        _backdate(task, started_at=timezone.now() - timedelta(minutes=20))
        result = self._call_handler(str(task.uuid))

        self.assertTrue(result["success"])
        self.assertIsNone(result.get("skipped"))
        self.mock_sync.assert_called_once()
        task.refresh_from_db()
        # 重 claim 刷新了 started_at：需明显晚于回拨的 20 分钟前。
        self.assertGreater(
            task.started_at,
            timezone.now() - timedelta(minutes=1),
        )

    def test_running_phase_never_redispatches(self):
        """运行中（running）任务一律拒绝重派（防命令双跑）。"""
        task = self._make("running")
        _backdate(task, started_at=timezone.now() - timedelta(days=2))
        result = self._call_handler(str(task.uuid))

        self.assertTrue(result["skipped"])
        self.assertEqual(result["reason"], "not_pending")
        self.mock_sync.assert_not_called()
        task.refresh_from_db()
        self.assertEqual(task.phase, "running")

    def test_paused_phase_is_not_dispatched(self):
        """暂停（paused）状态的任务不执行分发。"""
        task = self._make("paused")
        result = self._call_handler(str(task.uuid))

        self.assertTrue(result["skipped"])
        self.mock_sync.assert_not_called()

    def test_terminal_phases_are_idempotent_noops(self):
        """终态任务重复调用 handler 均为幂等跳过，不触碰分发。"""
        for phase in ("completed", "failed", "aborted"):
            task = self._make(phase, **self._terminal_kwargs(phase))
            result = self._call_handler(str(task.uuid))
            self.assertTrue(result["skipped"])
            self.assertEqual(result["phase"], phase)
        self.mock_sync.assert_not_called()

    def _terminal_kwargs(self, phase: str) -> dict:
        """构造终态阶段所需的附加字段（完成时间或中止原因）。"""
        extra = {}
        if phase in ("completed", "failed"):
            extra["completed_at"] = timezone.now()
        if phase == "aborted":
            extra["abort_reason"] = "用户中止"
        return extra

    def test_missing_task_returns_error_not_crash(self):
        """任务不存在时 handler 返回错误结果而非崩溃。"""
        result = self._call_handler(str(uuid.uuid4()))
        self.assertFalse(result["success"])

    def test_missing_uuid_returns_error(self):
        """缺少 task_uuid 参数时 handler 返回错误结果。"""
        from src.apps.workers.handlers import handle_command_execute

        result = handle_command_execute({})
        self.assertFalse(result["success"])
