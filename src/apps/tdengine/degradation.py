"""TDengine 降级状态机。

三种模式：
- ``unconfigured``：未配置 ``TDENGINE_URL``，遥测固定写入降级表（主库），
  不做恢复回迁；
- ``ok``：TDengine 可达，写入/查询走 TDengine；
- ``degraded``：已配置但写入失败，转为降级表；后台任务周期性探测恢复，
  恢复后回迁降级表数据。

状态用 Redis 键记录（丢失容忍：键丢失时下一次写入失败会重新标记降级，
探测成功会重新标记 ok，不会造成长期停留在错误状态）。
"""

from __future__ import annotations

from dataclasses import dataclass
from collections import Counter
from threading import Lock
from time import monotonic
from typing import Final

from django.core.cache import cache

from src.util.cache_keys import CACHE_KEY_TDENGINE_DEGRADED
from src.util.logger import Log

# 降级状态键 TTL（秒）：短于该值未刷新的键自动过期，等价于"状态未知"，
# 由下一次写入失败或探测成功重新确定，避免单次失败永久降级。
TDENGINE_DEGRADED_TTL: Final[int] = 300

# 状态变化域事件类型：降级与恢复各一种，消息中心订阅后向管理员发站内信。
TDENGINE_EVENT_DEGRADED = "tdengine.degraded"
TDENGINE_EVENT_RECOVERED = "tdengine.recovered"


def _publish_state_event(event_type: str, payload: dict) -> None:
    """发布状态变化域事件；发布失败不影响降级/恢复主流程。

    Args:
        event_type: 域事件类型标识。
        payload: 域事件负载字典。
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
        # 订阅者异常必须可见：历史上此处为 Log.debug，导致事件循环内
        # SynchronousOnlyOperation 被静默吞掉、恢复通知丢失且无告警。
        Log.warning(f"TDengine 状态事件发布失败: {type(exc).__name__}: {exc}")


def _utc_now():
    """返回当前 UTC 时间。

    Returns:
        带 UTC 时区信息的 ``datetime`` 对象。
    """
    from datetime import datetime, timezone

    return datetime.now(timezone.utc)


@dataclass(frozen=True)
class TdengineMode:
    """TDengine 运行模式快照。"""

    enabled: bool
    degraded: bool

    @property
    def use_fallback(self) -> bool:
        """是否应走主库降级表（未配置或已降级）。"""
        return not self.enabled or self.degraded


def is_tdengine_enabled() -> bool:
    """是否配置了 TDengine（``TDENGINE_URL`` 非空即视为启用）。"""
    from src.apps.tdengine.config import get_tdengine_config

    return bool(str(get_tdengine_config().get('url') or '').strip())


_HISTORY_DROP_COUNTS: Counter[str] = Counter()
_HISTORY_DROP_LOCK = Lock()
_HISTORY_DROP_LAST_LOG = 0.0
_HISTORY_FAMILIES = frozenset(("node_usage", "cpu_core", "network", "accelerator", "accelerator_process", "disk_health"))


def record_history_drop(**counts: int) -> None:
    """Count discarded historical rows without allocating per-node state."""
    global _HISTORY_DROP_LAST_LOG
    summary = None
    with _HISTORY_DROP_LOCK:
        for family, count in counts.items():
            if family in _HISTORY_FAMILIES and count > 0:
                _HISTORY_DROP_COUNTS[family] += int(count)
        now = monotonic()
        if _HISTORY_DROP_COUNTS and now - _HISTORY_DROP_LAST_LOG >= 60:
            _HISTORY_DROP_LAST_LOG = now
            summary = dict(_HISTORY_DROP_COUNTS)
    if summary is not None:
        Log.warning(f"TDengine 节点历史采样已丢弃（进程累计）: {summary}")


def history_drop_counts() -> dict[str, int]:
    """Return process-lifetime discard counters by historical data family."""
    with _HISTORY_DROP_LOCK:
        return dict(_HISTORY_DROP_COUNTS)


def _raw_redis():
    from src.util.redis_client import get_redis_client
    return get_redis_client(CACHE_KEY_TDENGINE_DEGRADED, write=True)


def _cache_get_degraded() -> bool:
    """读取降级状态键；缓存不可用（如 SimpleTestCase 隔离）时视为未降级。

    降级状态丢失的后果只是"下一次写入失败会重新标记"，不会长期停留在
    错误状态，因此这里对缓存异常静默放行。
    """
    try:
        raw, legacy = _raw_redis().mget(CACHE_KEY_TDENGINE_DEGRADED, cache.make_key(CACHE_KEY_TDENGINE_DEGRADED))
        if raw not in (None, b"", b"0", b"false", "", "0", "false"):
            return True
        return legacy is not None and bool(cache.get(CACHE_KEY_TDENGINE_DEGRADED))
    except Exception:
        try:
            return bool(cache.get(CACHE_KEY_TDENGINE_DEGRADED))
        except Exception:
            return False


def _cache_set_degraded() -> None:
    """写入降级状态键；缓存不可用时静默（状态仅作优化，非正确性依赖）。"""
    try:
        _raw_redis().set(CACHE_KEY_TDENGINE_DEGRADED, "1", ex=TDENGINE_DEGRADED_TTL)
    except Exception:
        pass
    try:
        cache.set(CACHE_KEY_TDENGINE_DEGRADED, True, timeout=TDENGINE_DEGRADED_TTL)
    except Exception:
        pass


def _cache_clear_degraded() -> None:
    """清除降级状态键；缓存不可用时静默。"""
    try:
        _raw_redis().delete(CACHE_KEY_TDENGINE_DEGRADED, cache.make_key(CACHE_KEY_TDENGINE_DEGRADED))
        return
    except Exception:
        pass
    try:
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
    except Exception:
        pass


def current_mode() -> TdengineMode:
    """读取当前 TDengine 模式。"""
    return TdengineMode(
        enabled=is_tdengine_enabled(),
        degraded=_cache_get_degraded(),
    )


def mark_degraded(reason: str = "") -> None:
    """标记 TDengine 降级；首次降级记 WARNING 并发事件，重复标记静默。

    Args:
        reason: 触发降级的原因说明。
    """
    already = _cache_get_degraded()
    if not already:
        Log.warning(f"TDengine 不可用，节点历史遥测暂停，可靠插件指标仍使用降级存储：{reason or '未知原因'}")
        _publish_state_event(TDENGINE_EVENT_DEGRADED, {"reason": reason, "at": _now_ms()})
    _cache_set_degraded()


def mark_ok() -> None:
    """标记 TDengine 恢复；仅在实际清除了降级键时记 INFO 并发事件。"""
    if _cache_get_degraded():
        _cache_clear_degraded()
        Log.info("TDengine 已恢复，遥测恢复写入时序库，待回迁数据由后台任务处理")
        _publish_state_event(TDENGINE_EVENT_RECOVERED, {"at": _now_ms()})


def _now_ms() -> int:
    """当前毫秒时间戳，用于事件去重与审计。"""
    import time

    return int(time.time() * 1000)


def refresh_degraded_ttl() -> None:
    """延续降级状态 TTL（写入成功走主库但 TDengine 仍未恢复时调用）。"""
    if _cache_get_degraded():
        _cache_set_degraded()
