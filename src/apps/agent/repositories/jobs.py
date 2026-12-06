"""后台任务队列的数据访问。

`AgentJob` 是 outbox 投影：任务本体在 worker 队列里，这张表只保留
「谁、什么状态、结果摘要」，供管理页展示与失败重投。

只读路径按 `owner` 过滤：队列状态是用户级可见信息，管理员身份不扩大
数据作用域。

安装任务（`scope="extension_install"`）额外需要状态闭环：worker 执行
体推进 `running/succeeded/failed`，用户在结束前可取消。状态迁移都带
乐观版本，取消与完成竞争时只有一个写入生效。
"""
from __future__ import annotations

from django.db import transaction
from django.db.models import Count, F

from src.apps.agent.models import AgentJob
from src.apps.agent.repositories.conversation import NotFound, VersionConflict


def list_jobs(owner, *, status: str = "", scope: str = "", limit: int = 100) -> list[AgentJob]:
    """列出当前用户的任务投影。

    Parameters
    ----------
    owner:
        当前用户。
    status:
        过滤状态；空串表示全部。
    scope:
        过滤作用域（如 ``extension_install``）；空串表示全部。
    limit:
        条数上限。

    Returns
    -------
    list[AgentJob]
        按创建时间倒序。
    """
    query = AgentJob.objects.filter(owner=owner)
    if status:
        query = query.filter(status=str(status))
    if scope:
        query = query.filter(scope=str(scope))
    return list(query.order_by("-created_at", "-id")[:max(1, min(limit, 200))])


def count_jobs_by_status(owner) -> dict[str, int]:
    """按状态统计当前用户的任务数。

    Returns
    -------
    dict[str, int]
        状态 → 条数，另含 `total`。
    """
    rows = (
        AgentJob.objects.filter(owner=owner)
        .values("status")
        .annotate(count=Count("id"))
    )
    counts: dict[str, int] = {str(row["status"]): int(row["count"]) for row in rows}
    counts["total"] = sum(counts.values())
    return counts


def create_job(
    owner,
    *,
    scope: str = "",
    payload: dict | None = None,
    timeout_seconds: int = 300,
    idempotency_key: str | None = None,
) -> AgentJob:
    """创建一条任务投影。

    Parameters
    ----------
    owner:
        任务归属用户。
    scope:
        作用域标识。
    payload:
        任务参数。
    timeout_seconds:
        超时秒数。
    idempotency_key:
        幂等键；重复提交返回已有行。

    Returns
    -------
    AgentJob
        新建或已存在的任务。
    """
    if idempotency_key:
        existing = AgentJob.objects.filter(idempotency_key=idempotency_key).first()
        if existing is not None:
            return existing
    return AgentJob.objects.create(
        owner=owner,
        scope=str(scope or "")[:50],
        payload=dict(payload or {}),
        timeout_seconds=max(1, int(timeout_seconds)),
        idempotency_key=idempotency_key,
    )


def get_job(owner, job_id) -> AgentJob | None:
    """按主键读取本人任务投影。

    Parameters
    ----------
    owner:
        当前用户；他人任务一律视作不存在（不泄露存在性）。
    job_id:
        任务主键。

    Returns
    -------
    AgentJob | None
        找到的任务；不存在或非本人返回 None。
    """
    return AgentJob.objects.filter(owner=owner, pk=job_id).first()


#: 允许用户取消的未结束状态。
CANCELLABLE_STATUSES = ("queued", "running")

#: 允许执行体推进的迁移（当前状态 → 目标状态）。
_JOB_TRANSITIONS = {
    "queued": ("running", "failed", "cancelled"),
    "running": ("succeeded", "failed", "cancelled"),
}


def cancel_job(owner, job_id) -> AgentJob:
    """取消未结束任务（乐观版本，重复取消报冲突）。

    Raises
    ------
    NotFound
        任务不存在或非本人。
    VersionConflict
        任务已结束，或版本不匹配（已被其他方推进）。
    """
    with transaction.atomic():
        job = AgentJob.objects.select_for_update().filter(owner=owner, pk=job_id).first()
        if job is None:
            raise NotFound(f"任务不存在: {job_id}")
        if job.status not in CANCELLABLE_STATUSES:
            raise VersionConflict("任务已结束，无法取消")
        job.status = "cancelled"
        job.version = F("version") + 1
        job.save(update_fields=["status", "version", "updated_at"])
        job.refresh_from_db()
    return job


def job_is_running(job_id) -> bool:
    """任务当前是否仍处于 running（取消复查用，不加锁）。"""
    return AgentJob.objects.filter(pk=job_id, status="running").exists()


def advance_job(job_id, target: str, *, result: dict | None = None, error_message: str = "") -> bool:
    """执行体推进任务状态；非法迁移或竞争写入返回 False。

    Parameters
    ----------
    job_id:
        任务主键（worker 侧已知，不重新校验归属）。
    target:
        目标状态。
    result:
        成功结果摘要；失败时忽略。
    error_message:
        失败原因（脱敏后的短文本）。

    Returns
    -------
    bool
        是否真的推进了状态。
    """
    with transaction.atomic():
        job = AgentJob.objects.select_for_update().filter(pk=job_id).first()
        if job is None or target not in _JOB_TRANSITIONS.get(job.status, ()):
            return False
        job.status = target
        job.version = F("version") + 1
        if result is not None:
            job.result = dict(result)
        if error_message:
            job.error_message = str(error_message)[:2000]
        job.save(update_fields=["status", "version", "updated_at", "result", "error_message"])
        job.refresh_from_db()
    return True


__all__ = [
    "CANCELLABLE_STATUSES",
    "advance_job",
    "cancel_job",
    "job_is_running",
    "count_jobs_by_status",
    "create_job",
    "get_job",
    "list_jobs",
]