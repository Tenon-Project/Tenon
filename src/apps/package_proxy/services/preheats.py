"""pip 预热任务：创建、幂等、取消与状态推进（T09）。

创建时校验项目、权限和目标（权限判定在管理 API/SDK 层完成，本层
以已认证上下文为准）；同作用域同幂等键同载荷返回既有结果，不同载荷
报冲突；事务提交后入队，只传任务 ID 与尝试代次；重复投递幂等；
补偿入队失败。
"""

from __future__ import annotations

import hashlib

from django.db import transaction
from django.utils import timezone

from src.apps.package_proxy.models import Artifact, PreheatItem, PreheatJob, SourceGroup
from src.apps.package_proxy.services.requirements import (
    ParsedRequirements,
    parse_requirements_text,
)
from src.apps.package_proxy.services.catalog import (
    ensure_artifact,
    ensure_snapshot,
)

PREHEAT_QUEUE = "package_proxy"
PREHEAT_TASK_TYPE = "package_proxy:preheat"


class PreheatError(RuntimeError):
    """预热任务操作失败：冲突、终态拒绝或状态非法。"""

    def __init__(self, reason: str, detail: str = "") -> None:
        """构造稳定业务错误。

        Args:
            reason: 稳定业务原因。
            detail: 补充定位。
        """
        super().__init__(f"{reason}" + (f"：{detail}" if detail else ""))
        self.reason = reason


def _digest_requirements(parsed: ParsedRequirements) -> str:
    """对结构化解析结果计算稳定请求摘要（幂等载荷比对依据）。"""
    lines = []
    for entry in parsed.requirements:
        lines.append(f"{entry.canonical}|{entry.raw_tail}|{entry.direct_url or ''}")
    for url in parsed.index_urls + parsed.extra_index_urls + parsed.find_links_urls:
        lines.append(f"src|{url}")
    return hashlib.sha256("\n".join(sorted(lines)).encode("utf-8")).hexdigest()


@transaction.atomic
def create_preheat_job(
    *,
    requested_by: str,
    requirements_text: str,
    idempotency_key: str,
    group_id: str | None = None,
    plugin_id: str = "",
    project_id: str = "",
    target: dict | None = None,
) -> tuple[PreheatJob, bool]:
    """创建（或幂等复用）预热任务并在提交后入队。

    Args:
        requested_by: 已认证发起者标识。
        requirements_text: 依赖清单原文。
        idempotency_key: 调用方幂等键（同作用域唯一）。
        group_id: 显式源组（空走规则/默认组解析）。
        plugin_id / project_id: 插件/项目作用域。
        target: Target 契约字段。

    Returns:
        (任务实体, 是否新建)；复用时任务可能已完成。

    Raises:
        PreheatError: 清单解析失败、显式源组非法或幂等载荷冲突。
    """
    parsed = parse_requirements_text(requirements_text)
    if not parsed.requirements:
        raise PreheatError("依赖清单为空")
    digest = _digest_requirements(parsed)

    group: SourceGroup | None = None
    if group_id:
        group = SourceGroup.objects.filter(group_id=group_id).first()
        if group is None:
            raise PreheatError("显式指定的源组不存在", group_id)
        if not group.enabled:
            raise PreheatError("显式指定的源组已禁用", group_id)

    existing = PreheatJob.objects.filter(idempotency_key=idempotency_key).first()
    if existing is not None:
        if (existing.requirements_digest != digest or existing.target != (target or {})
                or existing.group_id != (group.pk if group else None)
                or existing.requested_by != requested_by or existing.plugin_id != (plugin_id or "")
                or existing.project_id != (project_id or "")):
            raise PreheatError("幂等键已存在且载荷不同", idempotency_key)
        return existing, False

    job = PreheatJob.objects.create(
        requested_by=requested_by,
        plugin_id=plugin_id or "",
        project_id=project_id or "",
        group=group,
        target=target or {},
        requirements_digest=digest,
        requirements_text=requirements_text,
        idempotency_key=idempotency_key,
        status=PreheatJob.STATUS_QUEUED,
    )
    # 入队只带任务 ID 与尝试代次；on_commit 保证 worker 可见
    transaction.on_commit(lambda: _enqueue_preheat(str(job.id)))
    return job, True


def _enqueue_preheat(job_id: str) -> None:
    """事务提交后投递预热任务（幂等键防重复投递副作用）。"""
    from src.util.logger import Log
    from src.apps.workers.task_queue import TaskQueue

    try:
        TaskQueue.enqueue(
            PREHEAT_QUEUE,
            PREHEAT_TASK_TYPE,
            {"job_id": job_id},
            idempotency_key=f"preheat:{job_id}:{PreheatJob.objects.get(pk=job_id).attempt_count}",
        )
    except Exception as exc:  # noqa: BLE001 - 入队失败补偿，不阻断已提交任务
        Log.warning(f"预热任务入队失败（等待调度补偿）: {job_id} {exc}")


def request_cancel(job: PreheatJob) -> bool:
    """请求取消：活动态转 cancel_requested，终态拒绝。

    Returns:
        受理 True；终态 False。
    """
    updated = PreheatJob.objects.filter(pk=job.pk, status__in=PreheatJob.ACTIVE_STATUSES).update(
        status=PreheatJob.STATUS_CANCEL_REQUESTED
    )
    return bool(updated)


def confirm_cancelled(job: PreheatJob) -> None:
    """Worker 观测到取消请求后落终态。"""
    now = timezone.now()
    PreheatJob.objects.filter(pk=job.pk, status=PreheatJob.STATUS_CANCEL_REQUESTED).update(
        status=PreheatJob.STATUS_CANCELLED, finished_at=now
    )


def begin_attempt(job: PreheatJob, *, stage: str) -> int | None:
    """推进到指定执行阶段并递增尝试代次。

    Args:
        job: 任务实体。
        stage: 目标阶段（resolving / downloading）。

    Returns:
        新尝试代次；任务已终态或取消请求中返回 None。
    """
    allowed = {
        PreheatJob.STATUS_RESOLVING: (PreheatJob.STATUS_QUEUED,),
        PreheatJob.STATUS_DOWNLOADING: (PreheatJob.STATUS_RESOLVING,),
    }
    from_states = allowed.get(stage, ())
    with transaction.atomic():
        rows = PreheatJob.objects.select_for_update().filter(pk=job.pk)
        current = rows.first()
        if current is None:
            return None
        if current.status == PreheatJob.STATUS_CANCEL_REQUESTED:
            return None
        if current.status not in from_states:
            return None
        current.attempt_count += 1
        next_attempt = current.attempt_count
        PreheatJob.objects.filter(pk=current.pk).update(
            status=stage, attempt_count=next_attempt, updated_at=timezone.now()
        )
        return next_attempt


def materialize_items(
    job: PreheatJob,
    *,
    canonical_name: str,
    filenames: list[tuple[str, str]],
    group: SourceGroup,
) -> list[Artifact]:
    """把解析结论物化为条目与文件登记（幂等，重试只补缺失）。

    Args:
        filenames: (文件名, source_url) 列表。

    Returns:
        对应 Artifact 列表。
    """
    snapshot = ensure_snapshot(group, canonical_name)
    artifacts: list[Artifact] = []
    with transaction.atomic():
        for filename, source_url in filenames:
            artifact = ensure_artifact(
                snapshot, kind=Artifact.KIND_WHEEL, original_filename=filename, source_url=source_url
            )
            PreheatItem.objects.get_or_create(
                job=job,
                canonical_name=canonical_name,
                filename=filename,
                defaults={"artifact": artifact},
            )
            artifacts.append(artifact)
    return artifacts


def mark_item_result(
    job: PreheatJob,
    *,
    canonical_name: str,
    filename: str,
    result: str,
    failure_reason: str = "",
) -> None:
    """写回单条目结论。"""
    PreheatItem.objects.filter(
        job=job, canonical_name=canonical_name, filename=filename
    ).update(result=result, failure_reason=failure_reason[:300])


def finalize_job(job: PreheatJob) -> str:
    """按条目结论收敛任务终态；返回最终状态。

    成功条目全部 succeeded/skipped → succeeded；
    有成功有失败 → partial；全部失败 → failed。
    """
    now = timezone.now()
    items = list(job.items.all())
    ok = [i for i in items if i.result in (PreheatItem.RESULT_SUCCEEDED, PreheatItem.RESULT_SKIPPED)]
    failed = [i for i in items if i.result == PreheatItem.RESULT_FAILED]
    if not failed and ok and len(ok) == len(items):
        final = PreheatJob.STATUS_SUCCEEDED
    elif ok and failed:
        final = PreheatJob.STATUS_PARTIAL
    else:
        final = PreheatJob.STATUS_FAILED
    updated = PreheatJob.objects.filter(pk=job.pk).exclude(status__in=("cancel_requested", "cancelled")).update(
        status=final, finished_at=now,
        failure_reason=(failed[0].failure_reason if failed else "")[:300],
    )
    if not updated:
        confirm_cancelled(job)
        return PreheatJob.STATUS_CANCELLED
    return final


def retry_job(job: PreheatJob) -> PreheatJob | None:
    """失败/部分失败任务重试：新建关联尝试，成功条目复用。

    以数据库当前状态为准（内存对象可能滞后）；succeeded/cancelled
    终态拒绝重试。

    Returns:
        重新入队的任务实体；终态拒绝返回 None。
    """
    with transaction.atomic():
        current = PreheatJob.objects.select_for_update().filter(pk=job.pk).first()
        if current is None:
            return None
        if current.status not in (PreheatJob.STATUS_FAILED, PreheatJob.STATUS_PARTIAL):
            return None
        current.status = PreheatJob.STATUS_QUEUED
        current.finished_at = None
        current.failure_reason = ""
        current.save(update_fields=["status", "finished_at", "failure_reason", "updated_at"])
        current.items.filter(result=PreheatItem.RESULT_FAILED).update(result=PreheatItem.RESULT_PENDING, failure_reason="")
        transaction.on_commit(lambda: _enqueue_preheat(str(current.id)))
        return current
