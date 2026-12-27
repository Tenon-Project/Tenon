"""V2 文件分发持久化恢复。

队列仅是短期投递介质；任务事实、派发代次和 Worker 租约均保存在
数据库中。本模块由独立 Scheduler 有界扫描，恢复 Redis 队列丢失、
Worker 崩溃和长时间无回执的节点派发。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db import transaction
from django.db.models import Exists, OuterRef, Q
from django.utils import timezone

from src.apps.group.file_send.models import (
    DistributionNodeProgress,
    DistributionTaskV2,
)
from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
from src.util.logger import Log


PENDING_REQUEUE_AFTER = timedelta(minutes=2)
DISPATCH_CLAIM_TIMEOUT = timedelta(minutes=15)
INFLIGHT_STALE_AFTER = timedelta(hours=2)
DEFAULT_RECOVERY_LIMIT = 100
MAX_RECOVERY_LIMIT = 500


@dataclass(frozen=True)
class FileDistributionRecoveryResult:
    """一次恢复扫描的可观测结果。"""

    pending_requeued: int = 0
    dispatch_requeued: int = 0
    inflight_failed: int = 0
    tasks_finalized: int = 0

    @property
    def total_changed(self) -> int:
        """返回本次恢复扫描中发生变更的总数。"""
        return (
            self.pending_requeued
            + self.dispatch_requeued
            + self.inflight_failed
            + self.tasks_finalized
        )


def _normalize_limit(limit: int) -> int:
    """校验并规范化恢复扫描限制值。"""
    if type(limit) is not int or not 1 <= limit <= MAX_RECOVERY_LIMIT:
        raise ValueError(
            f"limit 必须是 1 到 {MAX_RECOVERY_LIMIT} 之间的整数"
        )
    return limit


def _pending_candidate_ids(*, now: datetime, limit: int) -> tuple[object, ...]:
    """获取需要重新投递的待处理任务 ID 列表。"""
    cutoff = now - PENDING_REQUEUE_AFTER
    return tuple(
        DistributionTaskV2.objects.filter(status="pending")
        .filter(
            Q(dispatch_enqueued_at__isnull=True)
            | Q(dispatch_enqueued_at__lte=cutoff)
        )
        .order_by("dispatch_enqueued_at", "uuid")
        .values_list("uuid", flat=True)[:limit]
    )


def _running_candidate_ids(*, now: datetime, limit: int) -> tuple[object, ...]:
    """获取需要恢复的运行中任务 ID 列表。"""
    claim_cutoff = now - DISPATCH_CLAIM_TIMEOUT
    inflight_cutoff = now - INFLIGHT_STALE_AFTER
    stale_claim_with_pending = Q(node_progress__status="pending") & (
        Q(dispatch_claim_token="")
        | Q(dispatch_claimed_at__isnull=True)
        | Q(dispatch_claimed_at__lte=claim_cutoff)
    )
    stale_inflight = Q(
        node_progress__status__in=FileSendServiceV2.INFLIGHT_PROGRESS_STATUSES,
        node_progress__updated_at__lte=inflight_cutoff,
    )
    nonterminal_progress = DistributionNodeProgress.objects.filter(
        task_id=OuterRef("pk"),
        status__in=("pending", *FileSendServiceV2.INFLIGHT_PROGRESS_STATUSES),
    )
    return tuple(
        DistributionTaskV2.objects.filter(status="running")
        .annotate(has_nonterminal_progress=Exists(nonterminal_progress))
        .filter(
            stale_claim_with_pending
            | stale_inflight
            | Q(has_nonterminal_progress=False)
        )
        .order_by("created_at", "uuid")
        .values_list("uuid", flat=True)
        .distinct()[:limit]
    )


def recover_file_distribution_tasks(
    *,
    now: datetime | None = None,
    limit: int = DEFAULT_RECOVERY_LIMIT,
) -> FileDistributionRecoveryResult:
    """恢复丢失投递、崩溃 Worker 租约与超时节点进度。"""

    normalized_limit = _normalize_limit(limit)
    observed_at = now or timezone.now()
    pending_cutoff = observed_at - PENDING_REQUEUE_AFTER
    claim_cutoff = observed_at - DISPATCH_CLAIM_TIMEOUT
    inflight_cutoff = observed_at - INFLIGHT_STALE_AFTER
    pending_requeued = 0
    dispatch_requeued = 0
    inflight_failed = 0
    tasks_finalized = 0

    # Redis 中的初始队列项丢失：推进代次后使用新的稳定 task id /
    # idempotency key 补投。若旧 Worker 在锁内崩溃，新代次不会被
    # 其 24 小时幂等锁误判为重复。
    for task_uuid in _pending_candidate_ids(
        now=observed_at,
        limit=normalized_limit,
    ):
        with transaction.atomic():
            try:
                task = DistributionTaskV2.objects.select_for_update().get(
                    uuid=task_uuid,
                )
            except DistributionTaskV2.DoesNotExist:
                continue
            if task.status != "pending":
                continue
            if (
                task.dispatch_enqueued_at is not None
                and task.dispatch_enqueued_at > pending_cutoff
            ):
                continue
            task.dispatch_generation += 1
            task.dispatch_enqueued_at = observed_at
            task.dispatch_claim_token = ""
            task.dispatch_claimed_at = None
            task.save(update_fields=[
                "dispatch_generation",
                "dispatch_enqueued_at",
                "dispatch_claim_token",
                "dispatch_claimed_at",
            ])
            FileSendServiceV2.enqueue_dispatch_on_commit(
                str(task.uuid),
                task.dispatch_generation,
            )
            pending_requeued += 1

    for task_uuid in _running_candidate_ids(
        now=observed_at,
        limit=normalized_limit,
    ):
        with transaction.atomic():
            try:
                task = DistributionTaskV2.objects.select_for_update().get(
                    uuid=task_uuid,
                )
            except DistributionTaskV2.DoesNotExist:
                continue
            if task.status != "running":
                continue

            progresses = list(
                DistributionNodeProgress.objects.select_for_update()
                .filter(task=task)
                .order_by("uuid")
            )
            for progress in progresses:
                if (
                    progress.status
                    in FileSendServiceV2.INFLIGHT_PROGRESS_STATUSES
                    and progress.updated_at <= inflight_cutoff
                ):
                    FileSendServiceV2._mark_dispatch_failure(
                        progress,
                        "文件分发进度超时（超过 2 小时未更新）",
                    )
                    FileSendServiceV2._release_backpressure_on_commit(
                        str(progress.node_id)
                    )
                    inflight_failed += 1

            has_pending = any(
                progress.status == "pending"
                for progress in progresses
            )
            claim_is_stale = (
                not task.dispatch_claim_token
                or task.dispatch_claimed_at is None
                or task.dispatch_claimed_at <= claim_cutoff
            )
            if has_pending and claim_is_stale:
                task.status = "pending"
                task.completed_at = None
                task.dispatch_generation += 1
                task.dispatch_enqueued_at = observed_at
                task.dispatch_claim_token = ""
                task.dispatch_claimed_at = None
                task.save(update_fields=[
                    "status",
                    "completed_at",
                    "dispatch_generation",
                    "dispatch_enqueued_at",
                    "dispatch_claim_token",
                    "dispatch_claimed_at",
                ])
                FileSendServiceV2.enqueue_dispatch_on_commit(
                    str(task.uuid),
                    task.dispatch_generation,
                )
                dispatch_requeued += 1
                continue

            if claim_is_stale:
                task.dispatch_claim_token = ""
                task.dispatch_claimed_at = None
                task.save(update_fields=[
                    "dispatch_claim_token",
                    "dispatch_claimed_at",
                ])

            if FileSendServiceV2._finalize_locked_task_if_complete(task):
                tasks_finalized += 1

    result = FileDistributionRecoveryResult(
        pending_requeued=pending_requeued,
        dispatch_requeued=dispatch_requeued,
        inflight_failed=inflight_failed,
        tasks_finalized=tasks_finalized,
    )
    if result.total_changed:
        Log.info(
            "[FileSendV2] 恢复扫描完成: "
            f"pending_requeued={result.pending_requeued}, "
            f"dispatch_requeued={result.dispatch_requeued}, "
            f"inflight_failed={result.inflight_failed}, "
            f"tasks_finalized={result.tasks_finalized}"
        )
    return result


__all__ = [
    "DISPATCH_CLAIM_TIMEOUT",
    "FileDistributionRecoveryResult",
    "INFLIGHT_STALE_AFTER",
    "PENDING_REQUEUE_AFTER",
    "recover_file_distribution_tasks",
]
