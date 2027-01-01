"""pip 缓存清理与恢复：LRU 分批清理与容量判定（T11）。

清理原则：优先清最久未使用文件；预热文件默认参与清理；跳过锁定、
使用中（fetching/deleting）与下载代次进行中的对象；删除前重新检查
全部锁、在用引用与代次；已签发链接按有效期保留读保护（对象删除由
对象存储短期 URL 语义自然失效，无需额外保留）。

容量语义（已确定范围）：自动清理后空间仍不足时，在线安装继续经
中央代理下载不缓存新文件并通知管理员；需要新增缓存的预热任务明确
报错，提示空间不足。
"""

from __future__ import annotations

import dataclasses

from django.db import transaction
from django.db.models import Exists, OuterRef, Sum
from django.utils import timezone

from src.apps.package_proxy.models import Artifact, ArtifactLock, CachePolicy, PreheatJob
from src.apps.package_proxy.services import storage

CLEANUP_BATCH_SIZE = 200
"""单次清理分批上限（短任务语义，重复调度不重复清理）。"""


class CapacityError(RuntimeError):
    """容量不足：需要新增缓存的预热任务明确报错（在线安装走不缓存降级）。"""


@dataclasses.dataclass(frozen=True)
class CleanupOutcome:
    """一次清理的结论事实。"""

    scanned: int
    evicted: int
    locked_skipped: int
    active_skipped: int
    freed_bytes: int
    failed_skipped: int = 0
    budget_exhausted: bool = False


def current_usage_bytes() -> int:
    """ready 态对象的字节总量（容量判定口径）。"""
    total = Artifact.objects.filter(status=Artifact.STATUS_READY).aggregate(
        total=Sum("size_bytes")
    )["total"]
    return int(total or 0)


def ensure_capacity_for(extra_bytes: int) -> None:
    """预热前容量判定：不足时先清理，仍不足明确报错。

    Raises:
        CapacityError: 清理后仍无法容纳——预热任务按契约报错。
    """
    policy = CachePolicy.load()
    if policy.max_cache_bytes <= 0:
        return  # 未配置容量上限：不启用容量判定
    used = current_usage_bytes()
    if used + extra_bytes <= policy.max_cache_bytes:
        return
    outcome = None
    if policy.lru_eviction_enabled:
        outcome = run_lru_cleanup(target_free_bytes=used + extra_bytes - policy.max_cache_bytes)
    used = current_usage_bytes()
    if used + extra_bytes > policy.max_cache_bytes:
        detail = (
            "本轮清理已达到批次上限，请稍后重试"
            if outcome and outcome.budget_exhausted else "请扩容或清理锁定文件"
        )
        raise CapacityError(
            f"缓存容量不足：已用 {used} 字节，预热需再新增 {extra_bytes} 字节，"
            f"上限 {policy.max_cache_bytes} 字节；{detail}"
        )


def _locked_candidates(batch):
    return set(ArtifactLock.objects.filter(
        artifact_id__in=[item.pk for item in batch]
    ).values_list("artifact_id", flat=True))


def run_lru_cleanup(*, target_free_bytes: int = 0) -> CleanupOutcome:
    """LRU 清理一批最久未使用对象（重复调度幂等）。

    Args:
        target_free_bytes: 期望至少腾出的字节数；0 表示常规巡检——
        按当前超出容量的部分计算目标，未超容量时不清理任何对象。

    Returns:
        清理结论事实。
    """
    policy = CachePolicy.load()
    if target_free_bytes <= 0:
        if not policy.lru_eviction_enabled:
            return CleanupOutcome(scanned=0, evicted=0, locked_skipped=0, active_skipped=0, freed_bytes=0)
        if policy.max_cache_bytes <= 0:
            return CleanupOutcome(scanned=0, evicted=0, locked_skipped=0, active_skipped=0, freed_bytes=0)
        used = current_usage_bytes()
        if used <= policy.max_cache_bytes:
            # 未超容量：巡检不清（重复调度零副作用）
            return CleanupOutcome(scanned=0, evicted=0, locked_skipped=0, active_skipped=0, freed_bytes=0)
        target_free_bytes = used - policy.max_cache_bytes

    scanned = evicted = locked_skipped = active_skipped = failed_skipped = 0
    freed = 0
    candidates = (
        Artifact.objects.filter(status=Artifact.STATUS_READY)
        .order_by("last_accessed_at", "created_at", "pk")
    )
    if not policy.preheat_evictable:
        candidates = candidates.exclude(preheat_items__result__in=("succeeded", "skipped"))
    candidates = candidates.annotate(
        _is_locked=Exists(ArtifactLock.objects.filter(artifact_id=OuterRef("pk")))
    )
    now = timezone.now()
    locked_skipped = candidates.filter(_is_locked=True).count()
    unlocked = candidates.filter(_is_locked=False)
    active_skipped = unlocked.filter(read_until__gt=now).count()
    eligible = unlocked.exclude(read_until__gt=now)
    scan_limit = CLEANUP_BATCH_SIZE * 4
    batch = list(eligible[: scan_limit + 1])
    has_more = len(batch) > scan_limit
    batch = batch[:scan_limit]
    locked = _locked_candidates(batch)
    for artifact in batch:
        scanned += 1
        # 删除前重新检查：锁定 / 在用 / 代次进行中
        if artifact.pk in locked:
            locked_skipped += 1
            continue
        if artifact.status != Artifact.STATUS_READY:
            active_skipped += 1
            continue
        with transaction.atomic():
            current = Artifact.objects.select_for_update().filter(
                pk=artifact.pk, status=Artifact.STATUS_READY, download_generation=artifact.download_generation
            ).first()
            if not current or (current.read_until and current.read_until > timezone.now()):
                active_skipped += 1
                continue
            if ArtifactLock.objects.filter(artifact=artifact).exists():
                locked_skipped += 1
                continue
            Artifact.objects.filter(pk=artifact.pk).update(status=Artifact.STATUS_DELETING)
        try:
            storage.delete_artifact_object(artifact)
        except Exception:
            # S3 删除失败：回滚 deleting → ready（登记与对象都保留，
            # 下轮巡检重试；不当作已删导致对象孤儿）
            Artifact.objects.filter(pk=artifact.pk).update(status=Artifact.STATUS_READY)
            failed_skipped += 1
            continue
        if (artifact.source_url or artifact.attempts.filter(cleaned_at=None).exists()
                or artifact.plugin_lock_intents.exists()):
            Artifact.objects.filter(pk=artifact.pk).update(status=Artifact.STATUS_MISSING, object_key="", size_bytes=0)
        else:
            Artifact.objects.filter(pk=artifact.pk).delete()
        evicted += 1
        freed += int(artifact.size_bytes or 0)
        if target_free_bytes and freed >= target_free_bytes:
            break
        if evicted >= CLEANUP_BATCH_SIZE:
            break
    return CleanupOutcome(
        scanned=scanned,
        evicted=evicted,
        locked_skipped=locked_skipped,
        active_skipped=active_skipped,
        failed_skipped=failed_skipped,
        freed_bytes=freed,
        budget_exhausted=freed < target_free_bytes and (has_more or scanned < len(batch)),
    )


def touch_accessed(artifact: Artifact) -> None:
    """授权命中后刷新最近访问时间（LRU 依据，含在线与预热路径）。"""
    Artifact.objects.filter(pk=artifact.pk).update(last_accessed_at=timezone.now())


def preheats_blocked_on_capacity() -> bool:
    """是否存在因容量不足而无法推进的预热任务（告警去重依据）。"""
    if not PreheatJob.objects.filter(
        status__in=(PreheatJob.STATUS_QUEUED, PreheatJob.STATUS_RESOLVING)
    ).exists():
        return False
    policy = CachePolicy.load()
    if policy.max_cache_bytes <= 0:
        return False
    return current_usage_bytes() > policy.max_cache_bytes
