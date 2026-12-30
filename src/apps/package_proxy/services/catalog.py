"""pip 缓存文件目录：身份登记、状态机与代次申领（T07）。

数据库短事务申领下载代次；事务外上传临时对象并校验，条件更新发布
当前代次——旧持有者不能覆盖新结果；并发失败者复用已完成对象。
"""

from __future__ import annotations

import dataclasses

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.package_proxy.models import Artifact, DownloadAttempt, ProjectSnapshot, SourceGroup


class CatalogError(RuntimeError):
    """目录操作失败：冲突或状态非法。"""


@dataclasses.dataclass(frozen=True)
class Claim:
    """一次下载申领结果。"""

    artifact: Artifact
    generation: int
    attempt: DownloadAttempt
    already_ready: bool


def ensure_snapshot(group: SourceGroup, canonical_name: str, *, policy_revision: int = 1) -> ProjectSnapshot:
    """取或建项目快照（同组同名幂等）。"""
    snapshot, _created = ProjectSnapshot.objects.get_or_create(
        group=group,
        canonical_name=canonical_name,
        defaults={"policy_revision": policy_revision},
    )
    return snapshot


def ensure_artifact(
    snapshot: ProjectSnapshot,
    *,
    kind: str,
    original_filename: str,
    source_url: str = "",
    source_mirror=None,
    sha256: str = "",
) -> Artifact:
    """取或建缓存文件登记（文件身份幂等，不重复建行）。

    Returns:
        既有或新建的 Artifact（missing 态）。
    """
    artifact, _created = Artifact.objects.get_or_create(
        snapshot=snapshot,
        original_filename=original_filename,
        defaults={
            "kind": kind,
            "source_url": source_url,
            "source_mirror": source_mirror,
            "sha256": sha256,
            "group": snapshot.group,
        },
    )
    if sha256 and artifact.sha256 and sha256 != artifact.sha256:
        raise CatalogError("同名文件摘要与已登记内容不符")
    if not _created and sha256 and sha256 == artifact.sha256 and source_url and artifact.status == Artifact.STATUS_MISSING:
        Artifact.objects.filter(pk=artifact.pk, status=Artifact.STATUS_MISSING, sha256=sha256).update(source_url=source_url, source_mirror=source_mirror)
        artifact.source_mirror = source_mirror
        artifact.source_url = source_url
    return artifact


def claim_download(artifact: Artifact, *, holder: str) -> Claim | None:
    """短事务申领下载权：状态机 missing/invalid → fetching 并递增代次。

    ready / deleting / fetching（他人持有中）不重复申领；
    fetching 且代次租约过期时允许新一代次接管（租约判定在 leases 模块）。

    Returns:
        申领成功返回 Claim；他人进行中返回 None（调用方等待或复用）。
    """
    with transaction.atomic():
        rows = Artifact.objects.select_for_update().filter(pk=artifact.pk)
        current = rows.first()
        if current is None:
            raise CatalogError("文件登记不存在")
        if current.status == Artifact.STATUS_DELETING:
            raise CatalogError("缓存正在清理")
        if current.status == Artifact.STATUS_READY:
            return Claim(artifact=current, generation=current.download_generation, attempt=_latest_attempt(current), already_ready=True)
        if current.status == Artifact.STATUS_FETCHING:
            active = _attempt_alive(current)
            if active is not None:
                return None  # 他人进行中
            DownloadAttempt.objects.filter(artifact=current, result=DownloadAttempt.RESULT_PENDING).update(
                result=DownloadAttempt.RESULT_FAILED, finished_at=timezone.now(), failure_reason="租约过期"
            )
        new_generation = current.download_generation + 1
        attempt = DownloadAttempt.objects.create(
            artifact=current, generation=new_generation, holder=holder
        )
        Artifact.objects.filter(pk=current.pk, download_generation=current.download_generation).update(
            status=Artifact.STATUS_FETCHING,
            download_generation=new_generation,
        )
        current.refresh_from_db()
        return Claim(artifact=current, generation=new_generation, attempt=attempt, already_ready=False)


@transaction.atomic
def publish_artifact(
    artifact: Artifact,
    *,
    generation: int,
    object_key: str,
    sha256: str,
    size_bytes: int,
) -> bool:
    """条件更新发布当前代次：旧持有者不能覆盖新结果。

    Returns:
        发布成功 True；代次已被超越（旧持有者）False——复用新结果即可。
    """
    now = timezone.now()
    updated = Artifact.objects.filter(
        pk=artifact.pk, download_generation=generation, status=Artifact.STATUS_FETCHING
    ).update(
        status=Artifact.STATUS_READY,
        source_mirror_id=artifact.source_mirror_id,
        source_url=artifact.source_url,
        object_key=object_key,
        sha256=sha256,
        size_bytes=size_bytes,
        last_accessed_at=now,
    )
    if not updated:
        return False
    from .plugin_locks import restore_requested
    restore_requested(artifact.pk, sha256)
    DownloadAttempt.objects.filter(artifact=artifact, generation=generation).update(
        result=DownloadAttempt.RESULT_SUCCEEDED, finished_at=now
    )
    return True


@transaction.atomic
def fail_attempt(artifact: Artifact, *, generation: int, reason: str) -> None:
    """记录一次失败尝试并回落状态（新一代次可重新申领）。"""
    now = timezone.now()
    Artifact.objects.select_for_update().filter(pk=artifact.pk).first()
    DownloadAttempt.objects.filter(artifact=artifact, generation=generation, result=DownloadAttempt.RESULT_PENDING).update(
        result=DownloadAttempt.RESULT_FAILED, failure_reason=reason[:300], finished_at=now
    )
    # 仅当仍是本代次时回落 missing；被超越则保持 fetching（新持有者负责）
    Artifact.objects.filter(
        pk=artifact.pk, download_generation=generation, status=Artifact.STATUS_FETCHING
    ).update(status=Artifact.STATUS_MISSING)


def mark_invalid(artifact: Artifact) -> None:
    """损坏文件转 invalid（校验失败时调用）。"""
    Artifact.objects.filter(pk=artifact.pk).update(status=Artifact.STATUS_INVALID)


def mark_deleting(artifact: Artifact) -> None:
    """清理前先标 deleting（删除动作由 storage 层执行）。"""
    Artifact.objects.filter(pk=artifact.pk).update(status=Artifact.STATUS_DELETING)


def _latest_attempt(artifact: Artifact) -> DownloadAttempt:
    """取文件最近一次尝试记录。"""
    return artifact.attempts.order_by("-generation").first()


def _attempt_alive(artifact: Artifact) -> DownloadAttempt | None:
    """判断当前代次是否仍有活跃租约（过期租约视为可接管）。"""
    from src.apps.package_proxy.services import leases

    latest = artifact.attempts.select_for_update().order_by("-generation").first()
    if latest is None or latest.result != DownloadAttempt.RESULT_PENDING:
        # 无活跃尝试记录：fetching 悬置态按租约超时可接管
        return None
    if timezone.now() - (latest.heartbeat or latest.claimed_at) > timezone.timedelta(seconds=leases.ATTEMPT_LEASE_SECONDS):
        return None
    return latest
