"""节点自定时任务批次聚合闭环测试（P1-1）。

背景：cron/cycle/interval 任务由 Node Agent 独立进程执行，完成信号只能靠
批次聚合补全。本测试覆盖：
- ``_resolve_current_batch``：首轮建批、并行复用、上一轮已完成开新轮
- ``handle_task_start`` 的批次关联（审计落 ``run_batch``）
- ``sweep_group_task_batches``：全部终态幂等 finalize + 事件补发
  （CLUSTER_TASK_RUN_FINISHED / GROUP_TASK_COMPLETED|FAILED）
- 未完成批次不收敛；超时段批次残留审计强制超时收敛
- worker/DAG 批次（trigger_source != cron）不被扫描器触碰
"""
from __future__ import annotations

import uuid
from datetime import timedelta

from django.utils import timezone

from src.apps.core.events.bus import default_event_bus
from src.apps.group.events import ClusterEventTypes
from src.apps.group.group_task.models import (
    Group_Task_Audit,
    GroupTask,
    GroupTaskRunBatch,
)
from src.apps.group.group_task.services.batch_finalize import sweep_group_task_batches
from src.apps.group.group_task.utils.GroupTaskResultUtil import GroupTaskResultUtil
from src.tests.base import BaseTestCase


class GroupTaskBatchFinalizeTests(BaseTestCase):
    """节点自定时任务批次聚合闭环测试。"""

    def _make_task(self, name: str = "cron-task") -> GroupTask:
        """创建用于批次测试的周期型集群任务。"""
        group = self.create_group(name=f"group-{name}")
        return GroupTask.objects.create(
            name=name,
            node_group=group,
            exec_type="cycle",
            command="echo hello",
            enable=True,
        )

    def _make_audit(self, task: GroupTask, node, batch, returncode: int | None = 0, finished: bool = True):
        """构造一条任务执行审计记录；finished=False 模拟未结束运行。"""
        end_time = timezone.now() if finished else None
        return Group_Task_Audit.objects.create(
            group_task=task,
            node=node,
            start_time=timezone.now() - timedelta(minutes=2),
            end_time=end_time,
            returncode=returncode if finished else None,
            status="0" if returncode == 0 else "1",
        )

    def test_resolve_current_batch_creates_then_reuses(self):
        """首轮建 cron 批次；第二次（并行节点上报）复用同一活跃批次。"""
        task = self._make_task()
        first = GroupTaskResultUtil._resolve_current_batch(task)
        self.assertIsNotNone(first)
        self.assertEqual(first.trigger_source, "cron")
        self.assertIsNone(first.completed_at)
        second = GroupTaskResultUtil._resolve_current_batch(task)
        self.assertEqual(second.pk, first.pk, "活跃批次未收敛前必须复用，不得另开批次")

    def test_resolve_current_batch_opens_new_round_after_finalize(self):
        """上一轮完成后，新启动开启新批次（不污染已结束批次）。"""
        task = self._make_task()
        first = GroupTaskResultUtil._resolve_current_batch(task)
        first.completed_at = timezone.now()
        first.save(update_fields=["completed_at"])
        second = GroupTaskResultUtil._resolve_current_batch(task)
        self.assertNotEqual(second.pk, first.pk)
        self.assertIsNone(second.completed_at)

    def test_handle_task_start_links_audit_to_current_batch(self):
        """真实 handle_task_start 链路：审计行落 ``run_batch``。"""
        from django.apps import apps

        task = self._make_task()
        node = self.create_node(name="batch-node")
        apps.get_app_config("node_manager").group_task_result_save_dir = "/tmp"
        util = GroupTaskResultUtil(str(node.uuid))
        # handle_task_start 是 async ORM（afirst/acreate），经 asgiref 同步桥执行
        from asgiref.sync import async_to_sync

        async_to_sync(util.handle_task_start)({
            "uuid": str(task.uuid),
            "timestamp": timezone.now().timestamp(),
            "mark": str(uuid.uuid4()),
        })
        audit = Group_Task_Audit.objects.filter(group_task=task).latest("start_time")
        self.assertIsNotNone(
            audit.run_batch,
            "cron 路径审计必须关联批次，否则批次趋势/重叠判定无数据来源",
        )
        self.assertEqual(audit.run_batch.trigger_source, "cron")

    def _unsubscribe(self, event_type: str, fn) -> None:
        """按引用精确移除本次测试新增的订阅器。"""
        subs = default_event_bus._subscribers.get(event_type, [])
        default_event_bus._subscribers[event_type] = [s for s in subs if s is not fn]

    def test_sweep_finalizes_terminal_batch_and_publishes_events(self):
        """全部审计到终态 → finalize 完成 + 完成/终态事件补发。"""
        task = self._make_task()
        node = self.create_node(name="batch-sweep-node")
        batch = GroupTaskResultUtil._resolve_current_batch(task)
        audit_ok = self._make_audit(task, node, batch, returncode=0)
        audit_ok.run_batch = batch
        audit_ok.save(update_fields=["run_batch"])

        received: list[str] = []

        def _capture(event):
            """收集事件类型到接收列表。"""
            received.append(event.event_type)

        event_types = (
            ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED,
            ClusterEventTypes.GROUP_TASK_COMPLETED,
            ClusterEventTypes.GROUP_TASK_EXECUTED,
        )
        for event_type in event_types:
            default_event_bus.subscribe(event_type, _capture)

        try:
            finalized = sweep_group_task_batches()
        finally:
            for event_type in event_types:
                self._unsubscribe(event_type, _capture)

        self.assertGreaterEqual(finalized, 1)
        batch.refresh_from_db()
        self.assertIsNotNone(batch.completed_at, "收敛后必须置 completed_at（恢复 should_skip_run 口径）")
        self.assertEqual(batch.total_nodes, 1)
        self.assertEqual(batch.ok_count, 1)
        self.assertEqual(batch.fail_count, 0)
        self.assertIn(ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED, received)
        self.assertIn(ClusterEventTypes.GROUP_TASK_COMPLETED, received)

    def test_sweep_skips_batch_with_pending_audit(self):
        """仍有节点未上报 stop 的批次不得提前收敛。"""
        task = self._make_task()
        node = self.create_node(name="batch-pending-node")
        batch = GroupTaskResultUtil._resolve_current_batch(task)
        audit = self._make_audit(task, node, batch, finished=True)
        audit.run_batch = batch
        audit.save(update_fields=["run_batch"])
        stuck = self._make_audit(task, node, batch, finished=False)
        stuck.run_batch = batch
        stuck.save(update_fields=["run_batch"])

        completed_prior = 0
        finalized = sweep_group_task_batches()
        batch.refresh_from_db()
        self.assertEqual(finalized, completed_prior, "存在未终态审计时不得 finalize")
        self.assertIsNone(batch.completed_at)

    def test_sweep_force_finalizes_stale_batch(self):
        """批次超过老化时长仍有节点失联 → 残留审计强制超时后收敛。"""
        from src.apps.group.group_task.services.batch_finalize import BATCH_STALE_HOURS

        task = self._make_task()
        node = self.create_node(name="batch-stale-node")
        batch = GroupTaskResultUtil._resolve_current_batch(task)
        batch.started_at = timezone.now() - timedelta(hours=BATCH_STALE_HOURS + 1)
        batch.save(update_fields=["started_at"])
        stuck = self._make_audit(task, node, batch, finished=False)
        stuck.run_batch = batch
        stuck.save(update_fields=["run_batch"])

        finalized = sweep_group_task_batches()
        batch.refresh_from_db()
        stuck.refresh_from_db()
        self.assertGreaterEqual(finalized, 1)
        self.assertIsNotNone(batch.completed_at, "失联批次必须兜底收敛，否则永远悬挂")
        self.assertIsNotNone(stuck.end_time)
        self.assertEqual(batch.fail_count, 1)

    def test_sweep_ignores_non_cron_batches(self):
        """非 cron 触发路径的批次（trigger_source=dag）不被补全器触碰——其事件链自带。"""
        task = self._make_task()
        node = self.create_node(name="batch-dag-node")
        batch = GroupTaskRunBatch.objects.create(group_task=task, trigger_source="dag")
        audit = self._make_audit(task, node, batch, finished=True)
        audit.run_batch = batch
        audit.save(update_fields=["run_batch"])

        sweep_group_task_batches()
        batch.refresh_from_db()
        self.assertIsNone(batch.completed_at, "dag 路径批次不得被 cron 补全器接管")

    def test_sweep_is_idempotent_for_completed_batch(self):
        """已收敛批次重扫不重复收敛、不重复计数。"""
        task = self._make_task()
        node = self.create_node(name="batch-retry-node")
        batch = GroupTaskResultUtil._resolve_current_batch(task)
        audit = self._make_audit(task, node, batch, finished=True)
        audit.run_batch = batch
        audit.save(update_fields=["run_batch"])

        first = sweep_group_task_batches()
        second = sweep_group_task_batches()
        self.assertGreaterEqual(first, 1)
        self.assertEqual(second, 0, "completed_at 已置位后扫描器必须跳过")
        batch.refresh_from_db()
        self.assertEqual(batch.total_nodes, 1)
