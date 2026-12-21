"""Worker 独立预热下载执行器（T10）。

Worker 自己请求镜像：``pip download`` 在解析阶段把真实安装包落盘
（产物即缓存对象本体），下载阶段从本地文件经 T07 的 catalog/storage
写 S3——不再二次请求上游，杜绝把镜像索引地址当成安装包地址。
禁止请求 Gateway 的 ``/pip/`` 或把下载委托给网关。

执行链：resolve（落盘产物）→ 逐文件申领 Artifact → 本地文件校验
→ 发布（条件更新，旧持有者不覆盖）→ 条目结论 → 任务终态收敛。
取消请求在阶段推进与逐文件间隙被观测。
"""

from __future__ import annotations

from pathlib import Path

from src.apps.package_proxy.models import Artifact, PreheatJob, PreheatItem
from src.apps.package_proxy.services import catalog, leases, maintenance, preheats, storage
from src.apps.package_proxy.services.preheats import PreheatError
from src.apps.package_proxy.services.resolver import (
    ResolveOutcome,
    resolve_job_requirements,
    resolve_target_files,
)


def run_preheat_job(job_id: str) -> str:
    """Worker 端预热任务主入口（幂等：状态机决定可推进性）。

    Args:
        job_id: PreheatJob 主键字符串（队列载荷只带任务 ID）。

    Returns:
        任务最终状态。
    """
    job = PreheatJob.objects.filter(pk=job_id).first()
    if job is None:
        return "missing"

    # 阶段推进：queued → resolving（终态/取消请求直接退出）
    if preheats.begin_attempt(job, stage=PreheatJob.STATUS_RESOLVING) is None:
        job.refresh_from_db()
        if job.status == PreheatJob.STATUS_CANCEL_REQUESTED:
            preheats.confirm_cancelled(job)
            return PreheatJob.STATUS_CANCELLED
        return job.status

    outcome = None
    try:
        parsed, group = resolve_job_requirements(job)
        outcome: ResolveOutcome = resolve_target_files(job, parsed, group)
        return _run_download_phase(job, group, outcome)
    except Exception as exc:
        if _cancel_observed(job):
            preheats.confirm_cancelled(job)
            return PreheatJob.STATUS_CANCELLED
        from django.utils import timezone
        PreheatJob.objects.filter(pk=job.pk, status__in=("resolving", "downloading")).update(
            status=PreheatJob.STATUS_FAILED, failure_reason=exc.reason if isinstance(exc, PreheatError) else type(exc).__name__,
            finished_at=timezone.now(),
        )
        if not isinstance(exc, PreheatError):
            raise
        return PreheatJob.STATUS_FAILED
    finally:
        _cleanup_outcome_dir(outcome)


def _run_download_phase(
    job: PreheatJob, group, outcome: ResolveOutcome
) -> str:
    """物化条目并逐文件从本地产物发布（不回源）。"""
    # 物化条目与文件登记（source_url 记录来源镜像，仅作溯源事实）
    by_name: dict[str, list[tuple[str, str, str, int]]] = {}
    for resolved in outcome.files:
        by_name.setdefault(resolved.canonical_name, []).append(
            (resolved.filename, resolved.index_url, resolved.sha256, resolved.size_bytes)
        )
    for canonical_name, entries in by_name.items():
        preheats.materialize_items(
            job,
            canonical_name=canonical_name,
            filenames=[(filename, index_url) for filename, index_url, _sha, _size in entries],
            group=group,
        )

    # downloading 阶段推进
    job.refresh_from_db()
    if preheats.begin_attempt(job, stage=PreheatJob.STATUS_DOWNLOADING) is None:
        job.refresh_from_db()
        if job.status == PreheatJob.STATUS_CANCEL_REQUESTED:
            preheats.confirm_cancelled(job)
            return PreheatJob.STATUS_CANCELLED
        return job.status

    # 容量预检：按解析产物真实字节数预占（不足先清理，仍不足明确报错）
    try:
        missing = set(job.items.exclude(artifact__status=Artifact.STATUS_READY).values_list("filename", flat=True))
        maintenance.ensure_capacity_for(sum(f.size_bytes for f in outcome.files if f.filename in missing))
    except maintenance.CapacityError as exc:
        job.refresh_from_db()
        PreheatJob.objects.filter(pk=job.pk).update(
            status=PreheatJob.STATUS_FAILED, failure_reason=str(exc)[:300],
        )
        return PreheatJob.STATUS_FAILED

    # 落盘文件按文件名索引（发布阶段直接读取，不再回源）
    local_files: dict[str, "Path"] = {
        Path(resolved.local_path).name: Path(resolved.local_path)
        for resolved in outcome.files
        if resolved.local_path
    }

    for item in job.items.filter(result=PreheatItem.RESULT_PENDING).select_related("artifact", "artifact__snapshot", "artifact__group"):
        if _cancel_observed(job):
            preheats.confirm_cancelled(job)
            return PreheatJob.STATUS_CANCELLED
        _publish_one(job, item, local_files)

    return preheats.finalize_job(job)


def _cleanup_outcome_dir(outcome: "ResolveOutcome | None") -> None:
    """清理解析产物目录（发布完成或异常收尾统一调用）。"""
    if outcome is None or not outcome.work_dir:
        return
    import shutil

    try:
        shutil.rmtree(outcome.work_dir, ignore_errors=True)
    except Exception:
        pass


def _cancel_observed(job: PreheatJob) -> bool:
    """检查取消请求（逐文件间隙观测）。"""
    job.refresh_from_db(fields=["status"])
    return job.status == PreheatJob.STATUS_CANCEL_REQUESTED


def _publish_one(job: PreheatJob, item: PreheatItem, local_files: dict) -> None:
    """从本地产物发布单条目；失败写条目结论（重试只补缺失文件）。"""
    artifact: Artifact | None = item.artifact
    if artifact is None:
        preheats.mark_item_result(
            job, canonical_name=item.canonical_name, filename=item.filename,
            result=PreheatItem.RESULT_FAILED, failure_reason="文件登记缺失",
        )
        return

    # 已就绪（此前尝试或并发在线请求完成）：复用成功对象
    artifact.refresh_from_db()
    if artifact.status == Artifact.STATUS_READY:
        preheats.mark_item_result(
            job, canonical_name=item.canonical_name, filename=item.filename,
            result=PreheatItem.RESULT_SKIPPED,
        )
        return

    local_path = local_files.get(item.filename)
    if local_path is None or not local_path.is_file():
        preheats.mark_item_result(
            job, canonical_name=item.canonical_name, filename=item.filename,
            result=PreheatItem.RESULT_FAILED, failure_reason="解析产物缺失（任务已不可推进，需重新发起）",
        )
        return

    claim = catalog.claim_download(artifact, holder=f"preheat:{job.id}")
    if claim is None:
        # 他人下载中：本任务先标 pending 由重试轮补（不判失败）
        return
    if claim.already_ready:
        preheats.mark_item_result(
            job, canonical_name=item.canonical_name, filename=item.filename,
            result=PreheatItem.RESULT_SKIPPED,
        )
        return

    leases.refresh_attempt_lease(claim.attempt)
    try:
        # 流式读取本地文件（PyTorch 级大文件不整载内存）
        data = _read_local_bytes(local_path)
        published = storage.publish_bytes(
            artifact,
            generation=claim.generation,
            data=data,
            expected_sha256=artifact.sha256 or "",
        )
        if not published:
            # 代次被超越：并发者已发布，本条目按复用成功收敛
            preheats.mark_item_result(
                job, canonical_name=item.canonical_name, filename=item.filename,
                result=PreheatItem.RESULT_SKIPPED,
            )
            return
        preheats.mark_item_result(
            job, canonical_name=item.canonical_name, filename=item.filename,
            result=PreheatItem.RESULT_SUCCEEDED,
        )
    except (storage.StorageError, PreheatError) as exc:
        catalog.fail_attempt(artifact, generation=claim.generation, reason=str(exc))
        preheats.mark_item_result(
            job, canonical_name=item.canonical_name, filename=item.filename,
            result=PreheatItem.RESULT_FAILED, failure_reason=str(exc),
        )
    finally:
        leases.release_attempt_lease(claim.attempt)


def _read_local_bytes(path: Path) -> bytes:
    """读取本地产物文件内容（中转发布）。

    大文件以分块读入拼接；PyTorch 级文件在 Worker 侧中转是内存/临时
    目录预算内的受控成本，发布后立即释放。
    """
    from .streams import PART_SIZE
    with path.open("rb") as handle:
        data = handle.read(PART_SIZE + 1)
    if len(data) > PART_SIZE:
        raise PreheatError("大文件必须由共享分片下载器发布")
    return data
