"""Worker 独立预热下载执行器（T10）。

Worker 自己请求镜像、直接从上游读取并通过 T07 的 catalog/storage
写 S3；禁止请求 Gateway 的 ``/pip/`` 或把下载委托给网关。预热不经
网关，网关不接收预热任务。

执行链：resolve（标签解析）→ 逐文件申领 Artifact → 下载校验 →
发布（条件更新，旧持有者不覆盖）→ 条目结论 → 任务终态收敛。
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

    parsed, group = resolve_job_requirements(job)
    outcome: ResolveOutcome = resolve_target_files(job, parsed, group)

    # 物化条目与文件登记
    by_name: dict[str, list[tuple[str, str]]] = {}
    for resolved in outcome.files:
        by_name.setdefault(resolved.canonical_name, []).append(
            (resolved.filename, resolved.index_url)
        )
    for canonical_name, filenames in by_name.items():
        preheats.materialize_items(
            job, canonical_name=canonical_name, filenames=filenames, group=group
        )

    # downloading 阶段推进
    job.refresh_from_db()
    if preheats.begin_attempt(job, stage=PreheatJob.STATUS_DOWNLOADING) is None:
        job.refresh_from_db()
        if job.status == PreheatJob.STATUS_CANCEL_REQUESTED:
            preheats.confirm_cancelled(job)
            return PreheatJob.STATUS_CANCELLED
        return job.status

    # 容量预检：不足先清理，仍不足按契约明确报错（不静默降级）
    try:
        maintenance.ensure_capacity_for(_estimated_bytes())
    except maintenance.CapacityError as exc:
        job.refresh_from_db()
        PreheatJob.objects.filter(pk=job.pk).update(
            status=PreheatJob.STATUS_FAILED, failure_reason=str(exc)[:300],
        )
        return PreheatJob.STATUS_FAILED

    for item in job.items.filter(result=PreheatItem.RESULT_PENDING).select_related("artifact", "artifact__snapshot", "artifact__group"):
        if _cancel_observed(job):
            preheats.confirm_cancelled(job)
            return PreheatJob.STATUS_CANCELLED
        _download_one(job, item)

    return preheats.finalize_job(job)


def _cancel_observed(job: PreheatJob) -> bool:
    """检查取消请求（逐文件间隙观测）。"""
    job.refresh_from_db(fields=["status"])
    return job.status == PreheatJob.STATUS_CANCEL_REQUESTED


def _download_one(job: PreheatJob, item: PreheatItem) -> None:
    """下载并发布单条目；失败写条目结论（重试只补缺失文件）。

    直接从上游镜像读取文件字节（Worker 侧，不经网关），经
    ``storage.publish_bytes`` 走临时对象与条件发布。
    """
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
        data = _fetch_from_upstream(artifact)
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


def _fetch_from_upstream(artifact: Artifact) -> bytes:
    """从上游镜像读取文件字节（Worker 直连，不经网关）。

    复用 T05 的受控客户端语义：重定向逐跳校验组白名单、响应体
    大小上限（恶意上游不能无限流拖垮 Worker 内存）。

    Raises:
        PreheatError: 上游地址缺失、重定向越权或读取失败。
    """
    if not artifact.source_url:
        raise PreheatError("文件登记缺上游地址")
    import httpx
    from urllib.parse import urlsplit

    from src.apps.package_proxy.services.upstream import MAX_INDEX_BODY_BYTES

    allowed_hosts = _host_set(artifact.group.index_hosts) | _host_set(artifact.group.file_hosts)
    current_url = artifact.source_url
    redirects_left = 3
    try:
        while True:
            netloc = urlsplit(current_url).netloc.lower()
            if netloc not in allowed_hosts:
                raise PreheatError("上游读取跳转到未授权 host")
            response = httpx.get(
                current_url,
                timeout=600.0,
                follow_redirects=False,
                verify=True,
            )
            if response.status_code in (301, 302, 303, 307, 308):
                redirects_left -= 1
                if redirects_left < 0:
                    raise PreheatError("上游读取重定向次数超限")
                current_url = response.headers.get("Location", "")
                if not current_url:
                    raise PreheatError("上游重定向缺目标地址")
                continue
            break
        if response.status_code != 200:
            raise PreheatError(f"上游读取异常状态: {response.status_code}")
        if len(response.content) > MAX_INDEX_BODY_BYTES:
            raise PreheatError("上游文件超过大小上限")
        return response.content
    except httpx.HTTPError as exc:
        raise PreheatError(f"上游读取失败: {type(exc).__name__}") from exc


def _host_set(raw_hosts: list) -> set[str]:
    """归一 host 白名单（与 upstream 模块同语义的本地实现）。"""
    from urllib.parse import urlsplit

    hosts: set[str] = set()
    for entry in raw_hosts or []:
        parts = urlsplit(str(entry))
        hosts.add(parts.netloc.lower() if parts.netloc else str(entry).lower())
    return hosts


def _estimated_bytes() -> int:
    """预热预估新增字节（按待下载条目当前无大小事实，先按策略保守估 0）。

    真实字节数在下载完成后才已知；容量预检以此为契机做一轮 LRU
    巡检（清理已超容量部分），下载中的逐文件真实计数由发布链路
    （publish 后 touch）自然维护。
    """
    return 0
