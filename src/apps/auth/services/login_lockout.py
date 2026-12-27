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
    """登录前锁定检查的不可变结果。"""

    locked: bool
    reason: str = ""

    @classmethod
    def unlocked(cls) -> "LockoutDecision":
        """返回允许继续登录的未锁定结果。

        Returns:
            未锁定的 ``LockoutDecision`` 实例。
        """
        return cls(locked=False, reason="")

    @classmethod
    def account_locked(cls) -> "LockoutDecision":
        """返回账户已锁定的判定结果。

        Returns:
            账户锁定状态的 ``LockoutDecision`` 实例。
        """
        return cls(locked=True, reason=LOCK_REASON_ACCOUNT)

    @classmethod
    def ip_locked(cls) -> "LockoutDecision":
        """返回客户端 IP 已锁定的判定结果。

        Returns:
            IP 锁定状态的 ``LockoutDecision`` 实例。
        """
        return cls(locked=True, reason=LOCK_REASON_IP)


def _normalize(value: str) -> str:
    """将值转换为去除首尾空白的字符串。

    Args:
        value: 原始输入字符串。

    Returns:
        去除首尾空白的字符串；``value`` 为假值时返回空串。
    """
    return str(value or "").strip()


def _normalized_account(username: str) -> str:
    """规范化用户名以便大小写不敏感地跟踪锁定状态。

    Args:
        username: 原始账户标识。

    Returns:
        转小写并去空白的用户名字符串。
    """
    return _normalize(username).lower()


def _normalized_ip(ip: str) -> str:
    """规范化客户端 IP 字符串，为空时回退到 ``"unknown"``。

    Args:
        ip: 原始客户端 IP 地址。

    Returns:
        去除空白的 IP 字符串，空白时返回 ``"unknown"``。
    """
    return _normalize(ip) or "unknown"


def _account_fail_key(username: str) -> str:
    """构造用于记录账户登录失败次数的缓存键。

    Args:
        username: 账户用户名。

    Returns:
        账户失败计数缓存键。
    """
    return f"{CACHE_PREFIX_ACCOUNT_LOCK_FAIL}{_normalized_account(username)}"


def _account_lock_key(username: str) -> str:
    """构造标记账户已锁定的缓存键。

    Args:
        username: 账户用户名。

    Returns:
        账户锁定标志缓存键。
    """
    return f"{CACHE_PREFIX_ACCOUNT_LOCKED}{_normalized_account(username)}"


def _ip_fail_key(ip: str) -> str:
    """构造用于记录 IP 登录失败次数的缓存键。

    Args:
        ip: 客户端 IP 地址。

    Returns:
        IP 失败计数缓存键。
    """
    return f"{CACHE_PREFIX_IP_LOCK_FAIL}{_normalized_ip(ip)}"


def _ip_lock_key(ip: str) -> str:
    """构造标记客户端 IP 已锁定的缓存键。

    Args:
        ip: 客户端 IP 地址。

    Returns:
        IP 锁定标志缓存键。
    """
    return f"{CACHE_PREFIX_IP_LOCKED}{_normalized_ip(ip)}"


def _get_security_config():
    """惰性获取当前生效的安全配置段。

    Returns:
        来自 ``setting`` 应用的安全设置对象。
    """
    return apps.get_app_config("setting").get_config().security


def _coerce_positive_int(value, default: int) -> int:
    """解析正整数配置值，非法或非正数时回退到默认值。

    Args:
        value: 原始配置值。
        default: 回退正整数默认值。

    Returns:
        解析后的正整数或 ``default``。
    """
    try:
        result = int(value)
    except (TypeError, ValueError):
        return default
    return result if result > 0 else default


def _read_lockout_settings() -> tuple[int, int, int, int]:
    """读取账户与 IP 锁定的阈值和窗口分钟数。

    Returns:
        ``(account_threshold, account_minutes, ip_threshold, ip_minutes)`` 四元组。
    """
    security_cfg = _get_security_config()
    account_threshold = _coerce_positive_int(security_cfg.account_lock_threshold, 5)
    account_minutes = _coerce_positive_int(security_cfg.account_lock_minutes, 5)
    ip_threshold = _coerce_positive_int(security_cfg.ip_lock_threshold, 20)
    ip_minutes = _coerce_positive_int(security_cfg.ip_lock_minutes, 15)
    return account_threshold, account_minutes, ip_threshold, ip_minutes


def _increment_counter(key: str, ttl: int) -> int:
    """原子初始化或递增带 TTL 的缓存计数器。

    Args:
        key: 存放整数计数的缓存键。
        ttl: 初始化键时的过期秒数。

    Returns:
        更新后的整数计数值。
    """
    if cache.add(key, 1, ttl):
        return 1
    return int(cache.incr(key))


def evaluate_lockout(ip: str, username: str) -> LockoutDecision:
    """执行登录前锁定检查：账户锁优先于 IP 锁，命中即拒绝。

    Args:
        ip: 客户端 IP 地址。
        username: 提交的登录用户名。

    Returns:
        描述是否锁定及原因的 ``LockoutDecision`` 实例。
    """
    account = _normalized_account(username)
    if account and cache.get(_account_lock_key(account)):
        return LockoutDecision.account_locked()
    if cache.get(_ip_lock_key(ip)):
        return LockoutDecision.ip_locked()
    return LockoutDecision.unlocked()


def record_failed_attempt(ip: str, username: str, *, account_exists: bool) -> None:
    """记录一次登录失败：账户计数器仅当用户存在时累加，IP 计数器始终累加。

    Args:
        ip: 客户端 IP 地址。
        username: 提交的登录用户名。
        account_exists: 目标用户名是否对应真实存在的账户。
    """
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
    """登录成功后清除该账户的失败计数与锁定状态。

    不清除 IP 计数器，避免放行共享 IP 上的持续爆破攻击。

    Args:
        username: 登录成功的账户用户名。
    """
    if not _normalized_account(username):
        return
    try:
        cache.delete(_account_fail_key(username))
        cache.delete(_account_lock_key(username))
    except Exception as exc:
        Log.warning(f"清除账户登录失败计数失败: {exc}")
