"""pip 中央代理 worker 任务注册（T10）。

预热任务由 Worker 独立执行：解析、回源、下载、校验与写 S3 都在
Worker 进程内完成，不经网关。队列契约遵循 ``apps.workers.task_queue``。
"""

from __future__ import annotations

from src.apps.package_proxy.services.preheat_download import run_preheat_job
from src.apps.workers.task_queue import register_terminal_failure_handler, task_handler
from .services.cleanup import report
from src.util.logger import Log

PACKAGE_PROXY_PREHEAT_TASK_TYPE = "package_proxy:preheat"


@task_handler(PACKAGE_PROXY_PREHEAT_TASK_TYPE)
def handle_preheat_task(payload: dict) -> dict:
    """执行预热任务并返回终态事实。

    Args:
        payload: 队列载荷（只含 job_id）。

    Returns:
        含 job_id 与最终状态的字典（worker 框架记录结果）。

    Raises:
        ValueError: 载荷缺 job_id（拒绝处理，不静默跳过）。
    """
    job_id = str(payload.get("job_id") or "").strip()
    if not job_id:
        raise ValueError("预热任务载荷缺 job_id")
    expected_attempt = payload.get("attempt_count")
    if expected_attempt is not None and (type(expected_attempt) is not int or expected_attempt < 0):
        raise ValueError("预热任务代次无效")
    final_status = run_preheat_job(job_id, expected_attempt=expected_attempt)
    Log.info(f"pip 预热任务完成: {job_id} -> {final_status}")
    return {"job_id": job_id, "final_status": final_status}


MAINTENANCE_CLEANUP_TASK_TYPE = "package_proxy.maintenance_cleanup"
ENQUEUE_RECOVERY_TASK_TYPE = "package_proxy.enqueue_recovery"


@task_handler(MAINTENANCE_CLEANUP_TASK_TYPE)
def handle_maintenance_cleanup(payload: dict) -> dict:
    """LRU 巡检清理短任务（Scheduler 投递或手动触发入队）。

    载荷可带 ``target_free_bytes``（手动触发指定目标）；未超容量且
    无目标时零清理。
    """
    from src.apps.package_proxy.services import maintenance

    target = 0
    raw_target = payload.get("target_free_bytes")
    if isinstance(raw_target, int) and not isinstance(raw_target, bool) and raw_target > 0:
        target = raw_target
    from .services.streams import cleanup_parts
    from src.apps.s3_storage.state import current_mode
    from .models import CleanupExecution

    guard_id = payload.get("guard_id")
    if guard_id:
        existing = CleanupExecution.objects.filter(pk=guard_id).first()
        if existing:
            if existing.requested_by != payload.get("requested_by") or existing.target_free_bytes != target:
                raise ValueError("清理任务与审批记录不一致")
            if existing.result is None:
                raise RuntimeError("清理已启动，禁止重复执行")
            report(guard_id, not existing.result["failed_skipped"], existing.result)
            return existing.result
    cleanup_parts(storage_available=not current_mode().use_local)
    if guard_id:
        CleanupExecution.objects.create(guard_id=guard_id, requested_by=payload["requested_by"], target_free_bytes=target)
    outcome = maintenance.run_lru_cleanup(target_free_bytes=target)
    Log.info(
        f"pip 缓存巡检: scanned={outcome.scanned} evicted={outcome.evicted} "
        f"freed={outcome.freed_bytes} failed={outcome.failed_skipped}"
    )
    result = {
        "evicted": outcome.evicted,
        "freed_bytes": outcome.freed_bytes,
        "failed_skipped": outcome.failed_skipped,
    }
    if guard_id:
        CleanupExecution.objects.filter(pk=guard_id).update(result=result)
        report(guard_id, not outcome.failed_skipped, result)
    return result


def cleanup_failed(payload, failure):
    """清理任务终态失败回调：向 guard 回报失败事实。"""
    from .models import CleanupExecution

    guard_id = payload.get("guard_id")
    if guard_id:
        saved = CleanupExecution.objects.filter(pk=guard_id).values_list("result", flat=True).first()
        report(guard_id, bool(saved and not saved["failed_skipped"]), saved or {"reason": "worker_failed"})


register_terminal_failure_handler(MAINTENANCE_CLEANUP_TASK_TYPE, cleanup_failed)


@task_handler(ENQUEUE_RECOVERY_TASK_TYPE)
def handle_enqueue_recovery(payload: dict) -> dict:
    """入队补偿：把停留 queued 且无活跃尝试的预热任务重新投递。"""
    from django.utils import timezone
    from datetime import timedelta

    from src.apps.package_proxy.models import PreheatJob
    from src.apps.package_proxy.services.preheats import _enqueue_preheat

    stale_cutoff = timezone.now() - timedelta(minutes=10)
    recovered = 0
    # 新 Worker 在取消后至多等待自身子进程和本地解析服务退出，不会等待共享下载。
    # 重启可能丢失取消回执；两分钟后安全收敛新协议任务，旧任务保留原保守窗口。
    PreheatJob.objects.filter(status="cancel_requested", updated_at__lt=timezone.now() - timedelta(minutes=2)).exclude(
        progress_json={}).update(status="cancelled", finished_at=timezone.now(), updated_at=timezone.now())
    stalled = PreheatJob.objects.filter(
        status__in=("resolving", "downloading", "cancel_requested"),
        updated_at__lt=timezone.now() - timedelta(minutes=70),
    )
    stalled.filter(status="cancel_requested").update(status="cancelled", finished_at=timezone.now(), updated_at=timezone.now())
    stalled.filter(status__in=("resolving", "downloading")).update(
        status="failed", failure_reason="worker_interrupted", finished_at=timezone.now(), updated_at=timezone.now())
    for job in PreheatJob.objects.filter(
        status=PreheatJob.STATUS_QUEUED, updated_at__lt=stale_cutoff
    ):
        _enqueue_preheat(str(job.id))
        PreheatJob.objects.filter(pk=job.pk).update(updated_at=timezone.now())
        recovered += 1
    if recovered:
        Log.info(f"pip 预热入队补偿: {recovered} 个任务重新投递")
    return {"recovered": recovered}


@task_handler("package_proxy:stream")
def handle_stream(payload: dict) -> dict:
    """执行共享文件下载任务（申领 holder 后由 worker 接管传输）。

    Args:
        payload: 队列载荷（只含 attempt_id）。

    Returns:
        是否成功申领（{"claimed": bool}；未申领到则为 False）。

    Raises:
        ValueError: 载荷字段缺失或类型非法。
    """
    from uuid import UUID
    from .models import DownloadAttempt
    from .services import catalog, streams

    if set(payload) != {"attempt_id"} or not isinstance(payload["attempt_id"], str):
        raise ValueError("下载任务参数无效")
    attempt_id = UUID(payload["attempt_id"])
    if not DownloadAttempt.objects.filter(pk=attempt_id, holder="online", result="pending").update(holder="worker"):
        return {"claimed": False}
    attempt = DownloadAttempt.objects.select_related("artifact__group").get(pk=attempt_id)
    streams.download(catalog.Claim(attempt.artifact, attempt.generation, attempt, False))
    return {"claimed": True}


@task_handler("package_proxy:index")
def handle_index(payload: dict) -> dict:
    """执行项目页索引刷新任务（委托 index_refresh.refresh）。

    Args:
        payload: 队列载荷（snapshot_id 与 revision）。

    Returns:
        刷新结论（文件数或 stale/offline/missing 占位）。

    Raises:
        ValueError: 载荷字段缺失或类型非法。
    """
    from uuid import UUID
    from .services.index_refresh import refresh

    if set(payload) != {"snapshot_id", "revision"} or not isinstance(payload["snapshot_id"], str) or type(payload["revision"]) is not int:
        raise ValueError("索引刷新参数无效")
    return refresh(UUID(payload["snapshot_id"]), payload["revision"])
