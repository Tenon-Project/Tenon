"""S3 存储降级的运行期模式。

模式解析：
- 未配置（``S3.ENDPOINT`` 为空）-> ``local_only``，对象固定写本地；
- 已配置且未标记降级 -> ``ok``，读写走 S3；
- 已配置且已标记降级 -> ``degraded``，读写走本地，恢复后回迁。

状态使用 Redis 键记录（丢失容忍：键过期后由下一次写入失败重新标记降级、探测成功重新标记 ok）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from django.core.cache import cache

from src.util.cache_keys import CACHE_KEY_S3_DEGRADED
from src.util.logger import Log

# 降级状态键 TTL（秒）：超时未刷新自动过期，由下一次写入失败或探测成功重新确定状态。
S3_DEGRADED_TTL: Final[int] = 300

# 状态变化域事件类型（由消息中心订阅后通知管理员）。
S3_EVENT_DEGRADED = "s3.degraded"
S3_EVENT_RECOVERED = "s3.recovered"

# 运行模式标识（本地模式下改用 Panel 票据代理）。
MODE_LOCAL_ONLY = "local_only"
MODE_OK = "ok"
MODE_DEGRADED = "degraded"


@dataclass(frozen=True)
class S3Mode:
    """S3 存储运行模式快照。"""

    configured: bool
    degraded: bool

    @property
    def mode(self) -> str:
        """返回当前运行模式标识。

        Returns:
            str: ``MODE_LOCAL_ONLY``、``MODE_DEGRADED`` 或 ``MODE_OK`` 之一。
        """
        if not self.configured:
            return MODE_LOCAL_ONLY
        return MODE_DEGRADED if self.degraded else MODE_OK

    @property
    def use_local(self) -> bool:
        """返回当前是否应读写本地文件系统。

        Returns:
            bool: 未配置 S3 或处于降级态时返回 ``True``。
        """
        return not self.configured or self.degraded


def is_s3_configured() -> bool:
    """检查是否已配置 S3 端点（``S3.ENDPOINT`` 非空）。

    Returns:
        bool: 去除空白后的 ``S3.ENDPOINT`` 非空时返回 ``True``。
    """
    from django.conf import settings

    return bool(str(settings.S3.get('ENDPOINT') or '').strip())


def current_mode() -> S3Mode:
    """读取当前 S3 存储运行模式。

    Returns:
        S3Mode: 包含配置存在性与降级标记的模式快照。
    """
    return S3Mode(configured=is_s3_configured(), degraded=_cache_get_degraded())


def mark_degraded(reason: str = "") -> None:
    """标记 S3 为降级态；仅在首次进入降级时记告警并发域事件。

    Args:
        reason: 可选的降级原因描述。
    """
    already = _cache_get_degraded()
    if not already:
        Log.warning(f"S3存储 不可用，文件读写降级到本地文件系统：{reason or '未知原因'}")
        _publish_state_event(S3_EVENT_DEGRADED, {"reason": reason, "at": _now_ms()})
    _cache_set_degraded()


def mark_ok() -> None:
    """标记 S3 已恢复；仅在实际清除了降级键时记录日志并发域事件。"""
    if _cache_get_degraded():
        _cache_clear_degraded()
        Log.info("S3存储 已恢复，文件读写恢复 S3，本地待迁对象由后台任务处理")
        _publish_state_event(S3_EVENT_RECOVERED, {"at": _now_ms()})


def refresh_degraded_ttl() -> None:
    """在仍走本地且 S3 尚未恢复时续期降级状态键 TTL。"""
    if _cache_get_degraded():
        _cache_set_degraded()


def _cache_get_degraded() -> bool:
    """读取降级状态键；缓存不可用时视为未降级（丢失容忍）。

    Returns:
        bool: 缓存中存在降级标记时返回 ``True``，否则返回 ``False``。
    """
    try:
        return bool(cache.get(CACHE_KEY_S3_DEGRADED))
    except Exception:
        return False


def _cache_set_degraded() -> None:
    """写入降级状态键，忽略缓存异常。"""
    try:
        cache.set(CACHE_KEY_S3_DEGRADED, True, timeout=S3_DEGRADED_TTL)
    except Exception:
        pass


def _cache_clear_degraded() -> None:
    """清除降级状态键，忽略缓存异常。"""
    try:
        cache.delete(CACHE_KEY_S3_DEGRADED)
    except Exception:
        pass


def _publish_state_event(event_type: str, payload: dict) -> None:
    """发布状态变化域事件，且不影响降级或恢复主流程。

    Args:
        event_type: 域事件标识（``S3_EVENT_DEGRADED`` 或 ``S3_EVENT_RECOVERED``）。
        payload: 事件载荷字典。
    """
    try:
        from src.apps.core.contracts.events import DomainEvent
        from src.apps.core.events.bus import default_event_bus

        default_event_bus.publish(DomainEvent(
            event_id=f"{event_type}:{payload.get('at', '')}",
            event_type=event_type,
            occurred_at=_utc_now(),
            actor=None,
            payload=payload,
        ))
    except Exception as exc:
        # 订阅者异常必须可见：避免在事件循环内静默吞掉 SynchronousOnlyOperation 导致恢复通知丢失。
        Log.warning(f"S3 状态事件发布失败: {type(exc).__name__}: {exc}")


def _utc_now():
    """返回当前带时区的 UTC 时间。

    Returns:
        datetime: 当前 UTC 时间戳。
    """
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


def _now_ms() -> int:
    """返回用于事件去重的当前毫秒级 Unix 时间戳。

    Returns:
        int: 当前毫秒时间戳。
    """
    import time

    return int(time.time() * 1000)
