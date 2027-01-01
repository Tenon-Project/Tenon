"""组级冻结事务：只锁定完整的已发布分区，跨组共享引用安全。"""
from __future__ import annotations

from uuid import UUID
from django.db import transaction
from django.utils import timezone
from src.apps.os_package_proxy.models import MetadataRelease, OsArtifact, RepoGroup, RepoGroupMembership, Repository


def partitions(repo: Repository) -> set[str]:
    """枚举仓库声明的顶层清单，杜绝把半数就绪的镜像标为冻结成功。"""
    if repo.format=="apk":
        from .apk_metadata import partitions as apk_partitions
        return apk_partitions(repo)
    if repo.format=="apt":
        return {"" if suite in ("/","./") else "dists/"+suite for suite in repo.suites}
    if repo.use_path_variables:
        return {f"{ver}/{arch}/repodata" for ver in repo.allowed_releasevers for arch in repo.allowed_basearches}
    return {"repodata"}


@transaction.atomic
def set_frozen(group_id: UUID, freeze: bool, *, actor: str, note: str="", revision: int) -> RepoGroup:
    """在共享仓库上按稳定次序加锁，实现跨组原子冻结与解冻。"""
    group=RepoGroup.objects.select_for_update().get(pk=group_id)
    if group.policy_revision!=revision:
        raise ValueError("源组版本已变化")
    if group.is_frozen==freeze:
        return group
    entries=list(RepoGroupMembership.objects.select_for_update().filter(group=group,enabled=True).order_by("repository_id"))
    if freeze and not entries:
        raise ValueError("源组中没有启用的仓库")
    repos={r.pk:r for r in Repository.objects.select_for_update().filter(pk__in=[e.repository_id for e in entries]).order_by("pk")}
    old=set()
    for entry in entries:
        if freeze:
            if OsArtifact.objects.filter(repository_id=entry.repository_id,status="deleting").exists():
                raise ValueError("存在进行中的回收，请稍后重试")
            snapshots={r.entry_key:str(r.pk) for r in MetadataRelease.objects.filter(repository_id=entry.repository_id,is_current=True)}
            wanted=partitions(repos[entry.repository_id])
            if not wanted or not wanted<=snapshots.keys():
                raise ValueError("存在尚未发布的分区")
            entry.pinned_releases_json={k:snapshots[k] for k in sorted(wanted)}
            MetadataRelease.objects.filter(pk__in=entry.pinned_releases_json.values()).update(is_pinned=True)
        else:
            old.update(entry.pinned_releases_json.values())
            entry.pinned_releases_json={}
        entry.save(update_fields=("pinned_releases_json",))
    if old:
        other=set()
        refs=RepoGroupMembership.objects.filter(repository_id__in=repos,group__is_frozen=True).exclude(group=group)
        for pins in refs.values_list("pinned_releases_json",flat=True):
            other.update(pins.values())
        MetadataRelease.objects.filter(pk__in=old-other).update(is_pinned=False)
    group.is_frozen=freeze
    group.frozen_by=actor if freeze else ""
    group.frozen_at=timezone.now() if freeze else None
    group.freeze_note=note[:256] if freeze else ""
    group.policy_revision+=1
    group.save(update_fields=("is_frozen","frozen_by","frozen_at","freeze_note","policy_revision"))
    return group
