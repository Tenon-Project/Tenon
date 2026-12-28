"""V2 文件分发恢复扫描的测试：丢失任务补投、崩溃租约失效与超时收敛。"""
from datetime import timedelta
from unittest.mock import patch

from django.utils import timezone

from src.apps.group.file_send.models import (
    DistributionNodeProgress,
    DistributionTaskV2,
    FileBundle,
)
from src.apps.group.file_send.recovery import recover_file_distribution_tasks
from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
from src.tests.base import BaseTestCase


class FileSendV2RecoveryTests(BaseTestCase):
    """recover_file_distribution_tasks 的恢复语义。"""

    def _task(self, name: str, *, status: str) -> tuple[DistributionTaskV2, object]:
        """创建指定状态的分发任务及其所属节点组、节点与文件包。"""
        group = self.create_group(f"{name}-group")
        node = self.create_node(f"{name}-node")
        bundle = FileBundle.objects.create(name=f"{name}-bundle", creator=self.admin_user)
        task = DistributionTaskV2.objects.create(
            group=group,
            bundle=bundle,
            receive_directory=f"/tmp/deploy/{name}",
            status=status,
            creator=self.admin_user,
        )
        return task, node

    def test_recovery_requeues_lost_pending_job_once_per_recovery_window(self):
        """丢失的 pending 任务被补投一次，同一恢复窗口内不重复补投。"""
        now = timezone.now()
        task, node = self._task("lost-pending", status="pending")
        DistributionNodeProgress.objects.create(task=task, node=node, status="pending")
        DistributionTaskV2.objects.filter(uuid=task.uuid).update(
            dispatch_enqueued_at=now - timedelta(minutes=10)
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue"
        ) as enqueue, self.captureOnCommitCallbacks(execute=True):
            result = recover_file_distribution_tasks(now=now)
            duplicate = recover_file_distribution_tasks(now=now)

        task.refresh_from_db()
        self.assertEqual(result.pending_requeued, 1)
        self.assertEqual(duplicate.total_changed, 0)
        self.assertEqual(task.status, "pending")
        self.assertEqual(task.dispatch_generation, 1)
        self.assertEqual(task.dispatch_enqueued_at, now)
        enqueue.assert_called_once_with(
            queue="file_distribution",
            task_type="dispatch_file_bundle",
            payload={
                "task_uuid": str(task.uuid),
                "generation": task.dispatch_generation,
            },
            task_id=FileSendServiceV2.dispatch_worker_task_id(
                str(task.uuid),
                task.dispatch_generation,
            ),
            idempotency_key=FileSendServiceV2.dispatch_idempotency_key(
                str(task.uuid),
                task.dispatch_generation,
            ),
        )

    def test_recovery_invalidates_stale_worker_claim_and_requeues_only_pending_nodes(self):
        """崩溃 worker 的旧租约被作废后重新入队，旧代次不得认领新任务。"""
        now = timezone.now()
        task, node = self._task("crashed-worker", status="running")
        DistributionNodeProgress.objects.create(task=task, node=node, status="pending")
        DistributionTaskV2.objects.filter(uuid=task.uuid).update(
            dispatch_claim_token="stale-claim",
            dispatch_claimed_at=now - timedelta(hours=1),
            dispatch_enqueued_at=now - timedelta(hours=1),
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue"
        ) as enqueue, self.captureOnCommitCallbacks(execute=True):
            result = recover_file_distribution_tasks(now=now)

        task.refresh_from_db()
        self.assertEqual(result.dispatch_requeued, 1)
        self.assertEqual(task.status, "pending")
        self.assertEqual(task.dispatch_claim_token, "")
        self.assertIsNone(task.dispatch_claimed_at)
        self.assertEqual(task.dispatch_generation, 1)
        enqueue.assert_called_once_with(
            queue="file_distribution",
            task_type="dispatch_file_bundle",
            payload={
                "task_uuid": str(task.uuid),
                "generation": task.dispatch_generation,
            },
            task_id=FileSendServiceV2.dispatch_worker_task_id(
                str(task.uuid),
                task.dispatch_generation,
            ),
            idempotency_key=FileSendServiceV2.dispatch_idempotency_key(
                str(task.uuid),
                task.dispatch_generation,
            ),
        )

        # 崩溃 Worker 的旧代次即使之后恢复也不得认领新任务。
        with patch(
            "src.apps.group.file_send.services.file_send_service_v2."
            "default_bundle_manifest_service.prepare",
        ) as prepare_manifest:
            self.assertFalse(FileSendServiceV2.dispatch_task(str(task.uuid), 0))
        prepare_manifest.assert_not_called()

    def test_recovery_fails_stale_inflight_progress_and_releases_backpressure(self):
        """长期停滞的 inflight 进度判超时失败，并释放对应背压许可。"""
        now = timezone.now()
        task, node = self._task("stale-inflight", status="running")
        progress = DistributionNodeProgress.objects.create(
            task=task,
            node=node,
            status="downloading",
        )
        DistributionNodeProgress.objects.filter(uuid=progress.uuid).update(
            updated_at=now - timedelta(hours=3)
        )

        with patch(
            "src.apps.performance.enforcer.BackpressureEnforcer.decrement_pending"
        ) as decrement, patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue"
        ) as enqueue, self.captureOnCommitCallbacks(execute=True):
            result = recover_file_distribution_tasks(now=now)

        task.refresh_from_db()
        progress.refresh_from_db()
        self.assertEqual(result.inflight_failed, 1)
        self.assertEqual(progress.status, "failure")
        self.assertIn("超时", progress.error_message)
        self.assertEqual(task.status, "failed")
        decrement.assert_called_once_with(str(node.uuid))
        enqueue.assert_not_called()

    def test_recovery_finalizes_task_if_worker_crashes_after_last_terminal_write(self):
        """最后一个节点已终态时 Worker 崩溃，任务不得永久 running。"""
        now = timezone.now()
        task, node = self._task("terminal-before-crash", status="running")
        DistributionNodeProgress.objects.create(
            task=task,
            node=node,
            status="failure",
            error_message="transport failed",
        )
        DistributionTaskV2.objects.filter(uuid=task.uuid).update(
            dispatch_claim_token="worker-died",
            dispatch_claimed_at=now,
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue"
        ) as enqueue:
            result = recover_file_distribution_tasks(now=now)

        task.refresh_from_db()
        self.assertEqual(result.tasks_finalized, 1)
        self.assertEqual(task.status, "failed")
        self.assertIsNotNone(task.completed_at)
        self.assertEqual(task.dispatch_claim_token, "")
        self.assertIsNone(task.dispatch_claimed_at)
        enqueue.assert_not_called()

    def test_recovery_does_not_touch_fresh_claim_or_fresh_inflight_progress(self):
        """新近认领与新近 inflight 的任务不被恢复扫描误伤。"""
        now = timezone.now()
        claimed_task, claimed_node = self._task("fresh-claim", status="running")
        DistributionNodeProgress.objects.create(
            task=claimed_task,
            node=claimed_node,
            status="pending",
        )
        DistributionTaskV2.objects.filter(uuid=claimed_task.uuid).update(
            dispatch_claim_token="fresh-claim",
            dispatch_claimed_at=now - timedelta(seconds=30),
        )
        inflight_task, inflight_node = self._task("fresh-inflight", status="running")
        DistributionNodeProgress.objects.create(
            task=inflight_task,
            node=inflight_node,
            status="downloading",
        )

        with patch(
            "src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue"
        ) as enqueue:
            result = recover_file_distribution_tasks(now=now)

        self.assertEqual(result.total_changed, 0)
        enqueue.assert_not_called()
