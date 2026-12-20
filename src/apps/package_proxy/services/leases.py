"""pip 下载租约：在线请求与预热竞争同一文件的去重协调（T07）。

Redis 存有期限的下载租约与协调状态；Redis 丢失不使锁、权限或任务
事实消失——持久互斥由 DownloadAttempt 的（artifact, generation）
唯一约束保证，租约只是活跃判定与快速接管的加速视图。
"""

from __future__ import annotations

from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from src.apps.package_proxy.models import DownloadAttempt

ATTEMPT_LEASE_SECONDS = 900
"""单次下载尝试的租约时长：超时未续即允许新一代次接管。"""

_REDIS_PREFIX = "pip_attempt:lease:"


def refresh_attempt_lease(attempt: DownloadAttempt) -> None:
    """为进行中的下载尝试写/续租约（下载长任务周期性调用）。"""
    cache.set(_lease_key(attempt), "1", timeout=ATTEMPT_LEASE_SECONDS)


def attempt_expired(attempt: DownloadAttempt) -> bool:
    """判断尝试是否已死：无租约且申领时间超过租约窗。

    租约丢失（Redis 清空）时按 claimed_at + 窗口兜底，不因 Redis
    故障而永久卡死 fetching。
    """
    if cache.get(_lease_key(attempt)) is not None:
        return False
    if attempt.claimed_at is None:
        return True
    return timezone.now() - attempt.claimed_at > timedelta(seconds=ATTEMPT_LEASE_SECONDS)


def release_attempt_lease(attempt: DownloadAttempt) -> None:
    """尝试结束时清理租约。"""
    cache.delete(_lease_key(attempt))


def _lease_key(attempt: DownloadAttempt) -> str:
    """租约键按文件与代次派生。"""
    return f"{_REDIS_PREFIX}{attempt.artifact_id}:{attempt.generation}"
