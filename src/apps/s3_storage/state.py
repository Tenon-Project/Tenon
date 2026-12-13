"""S3 存储降级的运行期模式。

模式解析：
- 未配置（``S3.ENDPOINT`` 为空）→ ``local_only``，对象固定写本地；
- 已配置且未标记降级 → ``ok``，读写走 S3；
- 已配置且已标记降级 → ``degraded``，读写走本地，恢复后回迁。

状态用 Redis 键记录（丢失容忍：键过期后由下一次写入失败重新标记降级、
探测成功重新标记 ok）。
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final

from django.core.cache import cache

from src.util.cache_keys import CACHE_KEY_S3_DEGRADED
from src.util.logger import Log

# 降级状态键 TTL（秒）：短于该值未刷新的键自动过期，等价于"状态未知"，
# 由下一次写入失败或探测成功重新确定。
S3_DEGRADED_TTL: Final[int] = 300

# 状态变化域事件类型：降级与恢复各一种，消息中心订阅后向管理员发站内信。
S3_EVENT_DEGRADED = "s3.degraded"
S3_EVENT_RECOVERED = "s3.recovered"

# 本地模式标识（预签名不可用时改用 Panel 票据代理）。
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
        """当前模式标识。"""
        if not self.configured:
            return MODE_LOCAL_ONLY
        return MODE_DEGRADED if self.degraded else MODE_OK

    @property
    def use_local(self) -> bool:
        """是否应读写本地文件系统（未配置或已降级）。"""
        return not self.configured or self.degraded


def is_s3_configured() -> bool:
    """是否配置了 S3 端点（``S3.ENDPOINT`` 非空即视为启用）。"""
    from django.conf import settings

    return bool(str(settings.S3.get('ENDPOINT') or '').strip())


def current_mode() -> S3Mode:
    """读取当前 S3 存储模式。"""
    return S3Mode(configured=is_s3_configured(), degraded=_cache_get_degraded())


def mark_degraded(reason: str = "") -> None:
    """标记 S3 降级；首次降级记 WARNING 并发事件，重复标记静默。"""
    already = _cache_get_degraded()
    if not already:
        Log.warning(f"S3存储 不可用，文件读写降级到本地文件系统：{reason or '未知原因'}")
        _publish_state_event(S3_EVENT_DEGRADED, {"reason": reason, "at": _now_ms()})
    _cache_set_degraded()


def mark_ok() -> None:
    """标记 S3 恢复；仅在实际清除了降级键时记 INFO 并发事件。"""
    if _cache_get_degraded():
        _cache_clear_degraded()
        Log.info("S3存储 已恢复，文件读写恢复 S3，本地待迁对象由后台任务处理")
        _publish_state_event(S3_EVENT_RECOVERED, {"at": _now_ms()})


def refresh_degraded_ttl() -> None:
    """延续降级状态 TTL（读写成功走本地但 S3 仍未恢复时调用）。"""
    if _cache_get_degraded():
        _cache_set_degraded()


def _cache_get_degraded() -> bool:
    """读取降级状态键；缓存不可用时视为未降级（丢失容忍）。"""
    try:
        return bool(cache.get(CACHE_KEY_S3_DEGRADED))
    except Exception:
        return False


def _cache_set_degraded() -> None:
    """写入降级状态键；缓存不可用时静默。"""
    try:
        cache.set(CACHE_KEY_S3_DEGRADED, True, timeout=S3_DEGRADED_TTL)
    except Exception:
        pass


def _cache_clear_degraded() -> None:
    """清除降级状态键；缓存不可用时静默。"""
    try:
        cache.delete(CACHE_KEY_S3_DEGRADED)
    except Exception:
        pass


def _publish_state_event(event_type: str, payload: dict) -> None:
    """发布状态变化域事件；发布失败不影响降级/恢复主流程。"""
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
        # 订阅者异常必须可见：历史上此处为 Log.debug，导致事件循环内
        # SynchronousOnlyOperation 被静默吞掉、恢复通知丢失且无告警。
        Log.warning(f"S3 状态事件发布失败: {type(exc).__name__}: {exc}")


def _utc_now():
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


def _now_ms() -> int:
    """当前毫秒时间戳，用于事件去重。"""
    import time

    return int(time.time() * 1000)
