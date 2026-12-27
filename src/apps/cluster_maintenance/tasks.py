"""由统一调度器调用的集群维护短时恢复任务。"""
from __future__ import annotations

from django.db import transaction
from django.utils import timezone

from src.apps.node_manager.models import ClusterMaintenanceBatch, ClusterMaintenanceRun
from src.apps.node_manager.services.cluster_maintenance import ClusterMaintenanceService


def reconcile_active_runs(*, limit: int = 100) -> dict[str, int]:
    """从持久化状态恢复滚动维护推进，并在超过截止时间后安全暂停。

    仅读取既有单节点任务的终态并推进状态机，不直接操作训练任务、节点命令或
    维护窗口。每次调用限制处理的维护任务数量，避免长时间占用调度器。

    Args:
        limit: 本轮最多检查的活跃维护任务数量。

    Returns:
        包含 ``paused_overdue``、``reconciled`` 与 ``health_checked`` 计数的字典。
    """
    now = timezone.now()
    expired = 0
    active_runs = list(
        ClusterMaintenanceRun.objects.filter(
            status__in=ClusterMaintenanceRun.ACTIVE_STATUSES,
        ).order_by("created_at")[:limit]
    )
    for run in active_runs:
        if run.deadline_at > now:
            continue
        with transaction.atomic():
            locked = ClusterMaintenanceRun.objects.select_for_update().filter(
                run_id=run.run_id,
                status__in=ClusterMaintenanceRun.ACTIVE_STATUSES,
                deadline_at__lte=now,
            ).first()
            if locked is None:
                continue
            locked.status = ClusterMaintenanceRun.Status.PAUSED
            locked.failure_reason = "滚动维护已超过截止时间，等待人工处理"
            locked.save(update_fields=["status", "failure_reason"])
            locked.batches.filter(
                status__in=(
                    ClusterMaintenanceBatch.Status.PENDING,
                    ClusterMaintenanceBatch.Status.DRAINING,
                    ClusterMaintenanceBatch.Status.EXECUTING,
                    ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE,
                ),
            ).update(status=ClusterMaintenanceBatch.Status.PAUSED)
            transaction.on_commit(
                lambda run_id=str(locked.run_id): ClusterMaintenanceService._audit(run_id, "deadline_paused"),
            )
            expired += 1

    reconciled = 0
    health_checked = 0
    for run in active_runs:
        run.refresh_from_db(fields=["status", "deadline_at"])
        if run.status not in ClusterMaintenanceRun.ACTIVE_STATUSES or run.deadline_at <= now:
            continue
        ClusterMaintenanceService.reconcile(str(run.run_id))
        reconciled += 1
        # 批次间隔由持久化完成时间判定；重启后仍可继续推进，绝不依赖内存定时器。
        ClusterMaintenanceService.advance(str(run.run_id))
        for batch_id in ClusterMaintenanceBatch.objects.filter(
            run=run, status=ClusterMaintenanceBatch.Status.PAUSED,
        ).values_list("batch_id", flat=True):
            ClusterMaintenanceService._recover_paused_batch(str(batch_id))
        batch_ids = list(
            ClusterMaintenanceBatch.objects.filter(
                run=run,
                status=ClusterMaintenanceBatch.Status.WAITING_HEALTH_GATE,
            ).values_list("batch_id", flat=True)
        )
        for batch_id in batch_ids:
            ClusterMaintenanceService.evaluate_health_gate(str(batch_id))
            health_checked += 1
    return {"paused_overdue": expired, "reconciled": reconciled, "health_checked": health_checked}
