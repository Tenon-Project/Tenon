from __future__ import annotations

from dataclasses import dataclass

from django.apps import apps
from django.core.cache import cache

from src.util.cache_keys import (
    CACHE_PREFIX_ACCOUNT_LOCK_FAIL,
    CACHE_PREFIX_ACCOUNT_LOCKED,
    CACHE_PREFIX_IP_LOCK_FAIL,
    CACHE_PREFIX_IP_LOCKED,
)
from src.util.logger import Log


LOCK_REASON_ACCOUNT = "account"
LOCK_REASON_IP = "ip"


@dataclass(frozen=True)
class LockoutDecision:
    locked: bool
    reason: str = ""

    @classmethod
    def unlocked(cls) -> "LockoutDecision":
        return cls(locked=False, reason="")

    @classmethod
    def account_locked(cls) -> "LockoutDecision":
        return cls(locked=True, reason=LOCK_REASON_ACCOUNT)

    @classmethod
    def ip_locked(cls) -> "LockoutDecision":
        return cls(locked=True, reason=LOCK_REASON_IP)


def _normalize(value: str) -> str:
    return str(value or "").strip()


def _normalized_account(username: str) -> str:
    return _normalize(username).lower()


def _normalized_ip(ip: str) -> str:
    return _normalize(ip) or "unknown"


def _account_fail_key(username: str) -> str:
    return f"{CACHE_PREFIX_ACCOUNT_LOCK_FAIL}{_normalized_account(username)}"


def _account_lock_key(username: str) -> str:
    return f"{CACHE_PREFIX_ACCOUNT_LOCKED}{_normalized_account(username)}"


def _ip_fail_key(ip: str) -> str:
    return f"{CACHE_PREFIX_IP_LOCK_FAIL}{_normalized_ip(ip)}"


def _ip_lock_key(ip: str) -> str:
    return f"{CACHE_PREFIX_IP_LOCKED}{_normalized_ip(ip)}"


def _get_security_config():
    return apps.get_app_config("setting").get_config().security


def _coerce_positive_int(value, default: int) -> int:
    try:
        result = int(value)
    except (TypeError, ValueError):
        return default
    return result if result > 0 else default


def _read_lockout_settings() -> tuple[int, int, int, int]:
    security_cfg = _get_security_config()
    account_threshold = _coerce_positive_int(security_cfg.account_lock_threshold, 5)
    account_minutes = _coerce_positive_int(security_cfg.account_lock_minutes, 5)
    ip_threshold = _coerce_positive_int(security_cfg.ip_lock_threshold, 20)
    ip_minutes = _coerce_positive_int(security_cfg.ip_lock_minutes, 15)
    return account_threshold, account_minutes, ip_threshold, ip_minutes


def _increment_counter(key: str, ttl: int) -> int:
    if cache.add(key, 1, ttl):
        return 1
    return int(cache.incr(key))


def evaluate_lockout(ip: str, username: str) -> LockoutDecision:
    """登录前锁定检查：账户锁优先于IP锁，命中即拒绝。"""
    account = _normalized_account(username)
    if account and cache.get(_account_lock_key(account)):
        return LockoutDecision.account_locked()
    if cache.get(_ip_lock_key(ip)):
        return LockoutDecision.ip_locked()
    return LockoutDecision.unlocked()


def record_failed_attempt(ip: str, username: str, *, account_exists: bool) -> None:
    """记录一次登录失败：账户计数器仅当用户存在时累加，IP计数器始终累加。"""
    account_threshold, account_minutes, ip_threshold, ip_minutes = _read_lockout_settings()
    account_window = account_minutes * 60
    ip_window = ip_minutes * 60

    if account_exists and _normalized_account(username):
        try:
            account_count = _increment_counter(_account_fail_key(username), account_window)
            if account_count >= account_threshold:
                cache.set(_account_lock_key(username), 1, account_window)
                cache.delete(_account_fail_key(username))
        except Exception as exc:
            Log.warning(f"记录账户登录失败计数失败: {exc}")

    try:
        ip_count = _increment_counter(_ip_fail_key(ip), ip_window)
        if ip_count >= ip_threshold:
            cache.set(_ip_lock_key(ip), 1, ip_window)
            cache.delete(_ip_fail_key(ip))
    except Exception as exc:
        Log.warning(f"记录IP登录失败计数失败: {exc}")


def clear_account_failures(username: str) -> None:
    """登录成功后清除该账户的失败计数器（不清除IP计数器，避免共享IP上的攻击）。"""
    if not _normalized_account(username):
        return
    try:
        cache.delete(_account_fail_key(username))
        cache.delete(_account_lock_key(username))
    except Exception as exc:
        Log.warning(f"清除账户登录失败计数失败: {exc}")
