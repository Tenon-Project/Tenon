"""pip 文件锁定：锁定期间免于自动清理（T11）。

锁按主体与资源唯一；释放自己的锁不影响其他持有者；删除前由
maintenance 重新检查全部锁。
"""

from __future__ import annotations

from django.db import IntegrityError, transaction

from src.apps.package_proxy.models import Artifact, ArtifactLock


class LockError(RuntimeError):
    """锁定操作失败：冲突或主体不符。"""


@transaction.atomic
def lock_artifact(artifact: Artifact, *, holder_kind: str, holder_id: str) -> ArtifactLock:
    """加锁（幂等：同主体同资源返回既有锁）。"""
    artifact = Artifact.objects.select_for_update().get(pk=artifact.pk)
    if artifact.status == Artifact.STATUS_DELETING:
        raise LockError("缓存正在清理")
    existing = ArtifactLock.objects.filter(
        artifact=artifact, holder_kind=holder_kind, holder_id=holder_id
    ).first()
    if existing is not None:
        return existing
    try:
        with transaction.atomic():
            lock = ArtifactLock.objects.create(
                artifact=artifact, holder_kind=holder_kind, holder_id=holder_id
            )
    except IntegrityError:
        # 并发同主体加锁：取既有实体收敛
        existing = ArtifactLock.objects.filter(
            artifact=artifact, holder_kind=holder_kind, holder_id=holder_id
        ).first()
        if existing is None:
            raise
        return existing
    return lock


@transaction.atomic
def unlock_artifact(artifact: Artifact, *, holder_kind: str, holder_id: str) -> bool:
    """解锁：只能解除自己的锁（主体不符拒绝，不影响其他持有者）。

    Returns:
        解除成功 True；自己的锁不存在 False。

    Raises:
        LockError: 文件存在其他主体的锁但自己未持锁——不能越权解除。
    """
    artifact = Artifact.objects.select_for_update().get(pk=artifact.pk)
    if holder_kind == "admin" and artifact.locks.filter(holder_kind="plugin").exists():
        raise LockError("文件正被插件锁定，无法手动解锁")
    if holder_kind == "plugin":
        if artifact.plugin_lock_intents.filter(holder_id=holder_id).delete()[0]:
            return True
    mine = ArtifactLock.objects.filter(
        artifact=artifact, holder_kind=holder_kind, holder_id=holder_id
    ).first()
    if mine is not None:
        mine.delete()
        return True
    if ArtifactLock.objects.filter(artifact=artifact).exists():
        raise LockError("锁属其他持有者，不能越权解除")
    return False


def has_any_lock(artifact: Artifact) -> bool:
    """文件是否存在任一有效锁（清理前的重新检查依据）。"""
    return ArtifactLock.objects.filter(artifact=artifact).exists()
