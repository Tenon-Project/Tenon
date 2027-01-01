import base64
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha1
from threading import BoundedSemaphore

import redis
from django.core.cache import cache, caches
from django.core.cache.backends.redis import RedisCache, RedisCacheClient, RedisSerializer
from django.db import transaction
from redis.exceptions import ClusterCrossSlotError, NoPermissionError, NoScriptError

from src.util.cache_keys import CACHE_PREFIX_API_COUNT, CACHE_TTL_API_COUNT, api_count_cache_key
from src.util.logger import Log
from src.util.redis_client import get_redis_client


_TDENGINE_API_COUNT_CIRCUIT_SECONDS = 60.0
_TDENGINE_API_COUNT_DISABLED_UNTIL = 0.0
_TDENGINE_API_COUNT_MAX_PENDING_WRITES = 32
_TDENGINE_API_COUNT_PENDING_WRITES = BoundedSemaphore(_TDENGINE_API_COUNT_MAX_PENDING_WRITES)
_TDENGINE_API_COUNT_EXECUTOR = ThreadPoolExecutor(max_workers=1, thread_name_prefix="api-count-tdengine")
_API_COUNT_PENDING_PREFIX = f"{CACHE_PREFIX_API_COUNT}pending:"
_API_COUNT_PENDING_INDEX_KEY = f"{CACHE_PREFIX_API_COUNT}pending-index"
_API_COUNT_FLUSH_LOCK_PREFIX = f"{CACHE_PREFIX_API_COUNT}flush-lock:"
_API_COUNT_FLUSH_LOCK_TTL = 120
_API_COUNT_MAX_FLUSH_PER_RUN = 512
# 待刷写索引的 72h 清扫窗口（分钟）：分钟聚合键 TTL 仅 CACHE_TTL_API_COUNT（2h），
# 早于该窗口的分钟桶聚合值必然已过期、永不落盘。超长 TDengine 故障期间持续
# 的请求会不断给索引键续 TTL，陈旧条目若无该清扫会无限堆积。
_API_COUNT_PENDING_RETENTION_MINUTES = 72 * 24 * 60
# 待刷写索引基数上限：故障或路径基数膨胀使成员超上限时，丢弃最旧超额部分
# （其聚合值已过期或即将过期）。仪表盘计数属丢失容忍的中间态，但丢弃须留证。
_API_COUNT_PENDING_MAX_MEMBERS = 100_000
# 触顶丢弃日志的补发窗口（秒）：flush 每 30s 一轮，持续超限须节流防日志洪泛。
_API_COUNT_PENDING_CAP_REWARN_SECONDS = 300.0
_PENDING_INDEX_CAP_REWARN_AT = 0.0

# 热路径降级日志节流：Redis/TDengine 故障期间每个请求的 except 分支都会命中，
# 逐请求打 WARNING 会把故障本身放大成日志洪泛。策略：同一降级组件首条失败
# 打 WARNING，持续失败期间静默（超过 5 分钟补发一次），恢复时打一条 INFO。
_DEGRADED_REWARN_SECONDS = 300.0
_DEGRADED_STATE_MAX_COMPONENTS = 512


def _summary_of(exc: BaseException) -> str:
    """将异常压成单行并截断至 200 字符的失败摘要。

    避免将完整连接串或凭证写入降级日志。

    Args:
        exc: 待摘要化的异常实例。

    Returns:
        紧凑的 ``"<类型>: <消息>"`` 摘要字符串。
    """
    text = " ".join(str(exc).split()) or type(exc).__name__
    return f"{type(exc).__name__}: {text[:200]}"


class _DegradedLogState:
    """降级日志节流状态（组件到最近一次 WARNING 时间戳及降级标记的映射）。

    组件键有界（近似 LRU 淘汰），防止异常态下键集合无界膨胀；同一组件仅保留
    一个时间戳条目，不跨请求累计其他状态。
    """

    def __init__(self) -> None:
        """初始化空的组件告警时间戳与降级集合。"""
        self._rewarn_at: dict[str, float] = {}
        self._degraded: set[str] = set()

    def note_failure(self, component: str, summary: str) -> bool:
        """登记一次降级失败，并返回本条是否应当输出 WARNING。

        仅在首条失败或距上次 WARNING 超过 5 分钟时输出日志。

        Args:
            component: 降级组件的逻辑名称。
            summary: 简洁的单行失败摘要。

        Returns:
            实际输出了 WARNING 日志时返回 True，否则返回 False。
        """
        now = time.time()
        last = self._rewarn_at.get(component)
        if last is not None and now - last < _DEGRADED_REWARN_SECONDS:
            return False
        self._rewarn_at[component] = now
        self._evict()
        first = component not in self._degraded
        self._degraded.add(component)
        if first:
            Log.warning(
                f"[degraded] {component} 不可用开始，持续期间同组件日志静默、"
                f"每 {_DEGRADED_REWARN_SECONDS / 60:.0f} 分钟补发一条；"
                f"最近失败：{summary}"
            )
        else:
            Log.warning(
                f"[degraded] {component} 持续不可用（距上次告警 "
                f"{int((now - last) / 60)} 分钟补发）；最近失败：{summary}"
            )
        return True

    def note_recovery(self, component: str) -> bool:
        """标记组件恢复正常；若之前处于降级态则输出一条 INFO 恢复日志。

        Args:
            component: 已恢复组件的逻辑名称。

        Returns:
            组件此前处于降级态时返回 True，否则返回 False。
        """
        if component not in self._degraded:
            return False
        self._rewarn_at.pop(component, None)
        self._degraded.discard(component)
        Log.info(f"[degraded] {component} 已恢复")
        return True

    def _evict(self) -> None:
        """状态条目超出上限时淘汰最早的组件记录。"""
        while len(self._rewarn_at) > _DEGRADED_STATE_MAX_COMPONENTS:
            oldest = min(self._rewarn_at, key=self._rewarn_at.get)
            self._rewarn_at.pop(oldest, None)
            self._degraded.discard(oldest)

    def reset(self) -> None:
        """在测试间清空全部跟踪状态。"""
        self._rewarn_at.clear()
        self._degraded.clear()


_degraded_log_state = _DegradedLogState()


def degraded_note_failure(component: str, exc: BaseException) -> bool:
    """记录一次热路径降级失败，并返回是否实际输出了 WARNING。

    Args:
        component: 降级组件的逻辑名称。
        exc: 热路径捕获的异常。

    Returns:
        实际输出了 WARNING 日志时返回 True，否则返回 False。
    """
    return _degraded_log_state.note_failure(component, _summary_of(exc))


def degraded_note_recovery(component: str) -> bool:
    """记录组件从降级状态恢复为正常。

    Args:
        component: 已恢复组件的逻辑名称。

    Returns:
        组件此前处于降级态时返回 True，否则返回 False。
    """
    return _degraded_log_state.note_recovery(component)


def degraded_reset_state() -> None:
    """清空降级节流状态（测试隔离用）。"""
    _degraded_log_state.reset()


def _normalize_api_path(path: str) -> str:
    """将对象票据请求聚合到固定前缀，避免计数存储包含票据。

    Args:
        path: 传入的请求路径。

    Returns:
        截断至 256 字符的规范化 API 路径，缺省为 ``"all"``。
    """
    from src.apps.s3_storage.tickets import OBJECT_PROXY_PREFIX

    if path and path.startswith(OBJECT_PROXY_PREFIX):
        return OBJECT_PROXY_PREFIX
    value = str(path or "all")[:256]
    return value or "all"


def _api_count_key(path: str, current_minute: int) -> str:
    """构建保存分钟级 API 调用计数的缓存键。

    Args:
        path: 规范化后的 API 路径或 ``"all"``。
        current_minute: Unix 时间戳对应的分钟桶索引。

    Returns:
        对应分钟计数器的缓存键。
    """
    if path == "all":
        return f"{CACHE_PREFIX_API_COUNT}{current_minute}"
    return api_count_cache_key(f"{CACHE_PREFIX_API_COUNT}{_normalize_api_path(path)}:{current_minute}")


def _pending_marker_key(path: str, current_minute: int) -> str:
    """构建待刷写 ``(路径, 分钟)`` 桶的逻辑标记键。

    Args:
        path: 待规范化并做 base64url 编码的请求路径。
        current_minute: Unix 时间戳对应的分钟桶索引。

    Returns:
        标识待刷写标记的逻辑缓存键。
    """
    encoded_path = base64.urlsafe_b64encode(_normalize_api_path(path).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{_API_COUNT_PENDING_PREFIX}{int(current_minute)}:{encoded_path}"


def _flush_lock_key(marker_key: str) -> str:
    """由标记键派生单桶分布式刷写锁键。

    Args:
        marker_key: 逻辑待刷写标记键。

    Returns:
        用于串行化该桶刷写操作的缓存键。
    """
    return api_count_cache_key(f"{_API_COUNT_FLUSH_LOCK_PREFIX}{marker_key[len(_API_COUNT_PENDING_PREFIX):]}")


def _pending_redis_client():
    """返回 Redis 原生客户端，用有序集合枚举待刷新的分钟桶。

    生产缓存后端固定为 Django RedisCache；测试或显式降级后端不具备该能力时
    返回 ``None``，实时缓存计数仍正常工作，仅不承诺 TDengine 历史落盘。

    Returns:
        原生 Redis 客户端实例；不可用时返回 ``None``。
    """
    try:
        return get_redis_client(cache.make_key(_API_COUNT_PENDING_INDEX_KEY), write=True)
    except Exception as exc:
        # 热路径：Redis 故障期间每个请求都会命中，走共享节流器避免日志洪泛。
        degraded_note_failure("redis-caching", exc)
        return None


def _record_pending_api_count(path: str, current_minute: int) -> None:
    """原子登记一个待持久化的 ``(路径, 分钟)`` 桶。

    标记使用普通缓存键做 TTL 回收，Redis ZSET 仅做可并发枚举的索引；同一分钟内
    的重复请求仅有首次会写入索引，避免将每个 API 请求转化为 TDengine 写入。
    索引自身的 72h 陈旧桶清扫与基数上限由 flush 轮（单实例 scheduler）维护，
    详见 ``_sweep_stale_pending_index``。

    Args:
        path: 待记录的请求路径。
        current_minute: Unix 时间戳对应的分钟桶索引。
    """
    marker_key = _pending_marker_key(path, current_minute)
    try:
        created = cache.add(api_count_cache_key(marker_key), 1, timeout=CACHE_TTL_API_COUNT)
    except Exception as exc:
        degraded_note_failure("redis-caching", exc)
        return
    degraded_note_recovery("redis-caching")
    if not created:
        return

    client = _pending_redis_client()
    if client is None:
        return
    try:
        physical_index_key = cache.make_key(_API_COUNT_PENDING_INDEX_KEY)
        physical_marker_key = cache.make_key(marker_key)
        client.zadd(physical_index_key, {physical_marker_key: int(current_minute)})
        client.expire(physical_index_key, CACHE_TTL_API_COUNT)
    except Exception as exc:
        # 索引写入失败时撤销标记，便于后续请求重新登记，避免历史写入永久卡在无索引标记上。
        cache.delete(api_count_cache_key(marker_key))
        degraded_note_failure("redis-caching", exc)


def _marker_from_physical_key(physical_marker_key: str) -> str | None:
    """将带 Django 前缀的物理缓存键还原为逻辑标记键。

    Args:
        physical_marker_key: 从待刷写 ZSET 取出的物理 Redis 键。

    Returns:
        逻辑标记键；前缀不匹配或无法构建时返回 ``None``。
    """
    try:
        physical_prefix = cache.make_key(_API_COUNT_PENDING_PREFIX)
    except Exception:
        return None
    if not physical_marker_key.startswith(physical_prefix):
        return None
    return f"{_API_COUNT_PENDING_PREFIX}{physical_marker_key[len(physical_prefix):]}"


def _parse_pending_marker(marker_key: str) -> tuple[int, str] | None:
    """将逻辑标记键解析为 ``(分钟, 路径)`` 二元组。

    Args:
        marker_key: 逻辑待刷写标记键。

    Returns:
        有效时返回 ``(current_minute, path)``，否则返回 ``None``。
    """
    if not marker_key.startswith(_API_COUNT_PENDING_PREFIX):
        return None
    try:
        minute_text, encoded_path = marker_key[len(_API_COUNT_PENDING_PREFIX):].split(":", 1)
        current_minute = int(minute_text)
        padding = "=" * (-len(encoded_path) % 4)
        path = base64.b64decode(
            (encoded_path + padding).encode("ascii"),
            altchars=b"-_",
            validate=True,
        ).decode("utf-8")
    except (UnicodeDecodeError, ValueError, TypeError):
        return None
    if not path or len(path) > 256 or "\x00" in path:
        return None
    return current_minute, path


def _remove_pending_api_count(marker_key: str, physical_marker_key: str) -> None:
    """从缓存与 Redis ZSET 索引中删除待刷写桶标记。

    Args:
        marker_key: 待从 Django 缓存删除的逻辑标记键。
        physical_marker_key: 待从 ZSET 索引移除的物理 Redis 键。
    """
    try:
        cache.delete(api_count_cache_key(marker_key))
    except Exception:
        pass
    client = _pending_redis_client()
    if client is None:
        return
    try:
        client.zrem(cache.make_key(_API_COUNT_PENDING_INDEX_KEY), physical_marker_key)
    except Exception as exc:
        Log.warning(f"API 调用计数待持久化索引清理失败: {exc}")


def _sweep_stale_pending_index(client, current_minute: int) -> int:
    """清理待刷写索引中永不可落盘或超基数的陈旧成员。

    每轮 flush 前调用（单实例 scheduler 路径）：
    1) score 早于 ``current_minute - RETENTION`` 的桶：分钟聚合键 TTL 仅 2h，
       更老的桶聚合值必然已过期，留在索引里只会膨胀 ZSET；
    2) 索引基数超 ``MAX_MEMBERS`` 时，按最旧分数逐批 ``zpopmin`` 丢弃超额部分，
       优先保留最新数据；
    3) 触顶丢弃事件经共享降级节流器输出 WARNING（首条、5 分钟补发与恢复 INFO），
       避免日志洪泛。

    Args:
        client: 绑定待刷写索引的原生 Redis 客户端。
        current_minute: 当前 Unix 分钟桶索引。

    Returns:
        本轮移除的陈旧或超额索引成员数量。
    """
    global _PENDING_INDEX_CAP_REWARN_AT
    index_key = cache.make_key(_API_COUNT_PENDING_INDEX_KEY)
    removed = 0
    cutoff = current_minute - _API_COUNT_PENDING_RETENTION_MINUTES
    try:
        removed += int(client.zremrangebyscore(index_key, "-inf", f"({cutoff}") or 0)
    except Exception as exc:
        degraded_note_failure("redis-caching", exc)

    try:
        overflow = int(client.zcard(index_key) or 0) - _API_COUNT_PENDING_MAX_MEMBERS
    except Exception as exc:
        degraded_note_failure("redis-caching", exc)
        return removed
    if overflow <= 0:
        real_now = time.time()
        if real_now >= _PENDING_INDEX_CAP_REWARN_AT and _PENDING_INDEX_CAP_REWARN_AT > 0:
            _PENDING_INDEX_CAP_REWARN_AT = 0.0
            degraded_note_recovery("api-count-index-cap")
        return removed

    drop_batch = min(overflow, _API_COUNT_MAX_FLUSH_PER_RUN)
    try:
        popped = client.zpopmin(index_key, drop_batch)
        removed += len(popped)
    except Exception as exc:
        degraded_note_failure("redis-caching", exc)
        return removed
    _PENDING_INDEX_CAP_REWARN_AT = time.time() + _API_COUNT_PENDING_CAP_REWARN_SECONDS
    degraded_note_failure(
        "api-count-index-cap",
        RuntimeError(
            f"待刷写索引超基数上限 {_API_COUNT_PENDING_MAX_MEMBERS}，"
            f"本批丢弃最旧 {len(popped)} 个分钟桶"
        ),
    )
    return removed


def _reset_pending_index_cap_state() -> None:
    """重置索引触顶丢弃的节流时间戳（测试隔离用）。"""
    global _PENDING_INDEX_CAP_REWARN_AT
    _PENDING_INDEX_CAP_REWARN_AT = 0.0


def flush_pending_api_call_counts(*, now: float | None = None) -> int:
    """将已关闭分钟桶异步写入 TDengine。

    仅由单实例 scheduler 调用。每轮先清扫 72h 前的陈旧索引成员并执行基数上限
    裁剪（见 ``_sweep_stale_pending_index``），再读取 Redis 聚合后的最终分钟值，
    并通过有界单线程执行器写入 TDengine，避免数据库 I/O 落在 HTTP 路径。

    Args:
        now: 可选的 Unix 时间戳覆写值，用于计算当前分钟桶。

    Returns:
        本轮成功入队待持久化的分钟桶数量。
    """
    current_minute = int((time.time() if now is None else now) // 60)
    client = _pending_redis_client()
    if client is None:
        return 0
    _sweep_stale_pending_index(client, current_minute)

    try:
        members = client.zrangebyscore(
            cache.make_key(_API_COUNT_PENDING_INDEX_KEY),
            "-inf",
            current_minute - 1,
            start=0,
            num=_API_COUNT_MAX_FLUSH_PER_RUN,
        )
    except Exception as exc:
        Log.warning(f"读取 API 调用计数待持久化索引失败: {exc}")
        return 0

    queued = 0
    for raw_member in members:
        physical_marker_key = (
            raw_member.decode("utf-8") if isinstance(raw_member, bytes) else str(raw_member)
        )
        marker_key = _marker_from_physical_key(physical_marker_key)
        parsed = _parse_pending_marker(marker_key or "")
        if parsed is None:
            try:
                client.zrem(cache.make_key(_API_COUNT_PENDING_INDEX_KEY), physical_marker_key)
            except Exception:
                pass
            continue

        minute, path = parsed
        if minute >= current_minute:
            continue
        try:
            count = int(cache.get(_api_count_key(path, minute), 0) or 0)
        except Exception:
            continue
        if count <= 0:
            _remove_pending_api_count(marker_key, physical_marker_key)
            continue

        try:
            lock_key = _flush_lock_key(marker_key)
            if not cache.add(lock_key, 1, timeout=_API_COUNT_FLUSH_LOCK_TTL):
                continue
        except Exception:
            continue

        def mark_persisted(
            marker_key: str = marker_key,
            physical_marker_key: str = physical_marker_key,
        ) -> None:
            """在分钟桶成功落盘 TDengine 后移除待刷写标记。

            Args:
                marker_key: 已落盘桶的逻辑标记键。
                physical_marker_key: 已落盘桶的物理 Redis 键。
            """
            _remove_pending_api_count(marker_key, physical_marker_key)

        def release_lock(lock_key: str = lock_key) -> None:
            """释放单桶刷写锁并忽略缓存异常。

            Args:
                lock_key: 待删除刷写锁的缓存键。
            """
            try:
                cache.delete(lock_key)
            except Exception:
                pass

        if _persist_to_tdengine(
            path,
            path,
            minute,
            on_success=mark_persisted,
            on_finished=release_lock,
        ):
            queued += 1
        else:
            release_lock()
    return queued


def _async_write_api_count(path: str, count: int, current_minute: int) -> bool:
    """带熔断保护地将单个分钟桶 API 调用计数写入 TDengine。

    Args:
        path: 规范化后的 API 路径或 ``"all"``。
        count: 该分钟的聚合请求次数。
        current_minute: Unix 时间戳对应的分钟桶索引。

    Returns:
        TDengine 写入成功返回 True，否则返回 False。
    """
    global _TDENGINE_API_COUNT_DISABLED_UNTIL
    if time.monotonic() < _TDENGINE_API_COUNT_DISABLED_UNTIL:
        return False
    try:
        from src.apps.tdengine.query import TDengineQuery

        ok = TDengineQuery.write_api_call_count(path, count, current_minute)
        if ok is False:
            _TDENGINE_API_COUNT_DISABLED_UNTIL = time.monotonic() + _TDENGINE_API_COUNT_CIRCUIT_SECONDS
        else:
            degraded_note_recovery("tdengine-writer")
        return bool(ok)
    except Exception as exc:
        _TDENGINE_API_COUNT_DISABLED_UNTIL = time.monotonic() + _TDENGINE_API_COUNT_CIRCUIT_SECONDS
        degraded_note_failure("tdengine-writer", exc)
        return False


def _run_scheduled_api_count_write(
    path: str,
    count: int,
    current_minute: int,
    on_success: Callable[[], None] | None = None,
    on_finished: Callable[[], None] | None = None,
) -> None:
    """执行已入队的 TDengine API 计数写入并释放并发信号量槽位。

    Args:
        path: 规范化后的 API 路径或 ``"all"``。
        count: 该分钟的聚合请求次数。
        current_minute: Unix 时间戳对应的分钟桶索引。
        on_success: 写入成功时执行的可选回调。
        on_finished: 写入尝试结束后始终执行的可选回调。
    """
    try:
        if _async_write_api_count(path, count, current_minute) and on_success is not None:
            try:
                on_success()
            except Exception as exc:
                Log.warning(f"API 调用计数持久化完成标记失败: {exc}")
    finally:
        if on_finished is not None:
            try:
                on_finished()
            except Exception as exc:
                Log.warning(f"API 调用计数持久化收尾失败: {exc}")
        try:
            _TDENGINE_API_COUNT_PENDING_WRITES.release()
        except ValueError:
            pass


def _schedule_tdengine_api_count_write(
    path: str,
    count: int,
    current_minute: int,
    *,
    on_success: Callable[[], None] | None = None,
    on_finished: Callable[[], None] | None = None,
) -> bool:
    """向有界后台执行器提交 TDengine API 计数写入任务。

    Args:
        path: 规范化后的 API 路径或 ``"all"``。
        count: 该分钟的聚合请求次数。
        current_minute: Unix 时间戳对应的分钟桶索引。
        on_success: 持久化成功时调用的可选回调。
        on_finished: 任务结束时调用的可选回调。

    Returns:
        成功提交返回 True；处于熔断期、队列饱和或提交失败时返回 False。
    """
    if time.monotonic() < _TDENGINE_API_COUNT_DISABLED_UNTIL:
        return False
    if not _TDENGINE_API_COUNT_PENDING_WRITES.acquire(blocking=False):
        return False
    try:
        _TDENGINE_API_COUNT_EXECUTOR.submit(
            _run_scheduled_api_count_write,
            path,
            count,
            current_minute,
            on_success,
            on_finished,
        )
        return True
    except Exception as exc:
        _TDENGINE_API_COUNT_PENDING_WRITES.release()
        Log.warning(f"TDengine API 调用计数异步任务提交失败: {exc}")
        return False


def _persist_to_tdengine(
    path: str,
    key_path: str,
    current_minute: int,
    *,
    on_success: Callable[[], None] | None = None,
    on_finished: Callable[[], None] | None = None,
) -> bool:
    """安排在当前数据库事务提交后将缓存分钟桶持久化至 TDengine。

    Args:
        path: 写入 TDengine 的规范化 API 路径。
        key_path: 读取缓存聚合计数的路径键。
        current_minute: Unix 时间戳对应的分钟桶索引。
        on_success: 持久化成功时调用的可选回调。
        on_finished: 执行结束时调用的可选回调。

    Returns:
        已立即调度或已登记至事务提交后执行时返回 True，否则返回 False。
    """
    if time.monotonic() < _TDENGINE_API_COUNT_DISABLED_UNTIL:
        return False
    try:
        count = int(cache.get(_api_count_key(key_path, current_minute), 0) or 0)
    except Exception:
        return False
    if count <= 0:
        return False

    scheduled: list[bool] = []

    def schedule() -> None:
        """在事务提交后提交延迟的 TDengine 写入任务。"""
        if on_success is None and on_finished is None:
            scheduled.append(_schedule_tdengine_api_count_write(path, count, current_minute))
        else:
            scheduled.append(
                _schedule_tdengine_api_count_write(
                    path,
                    count,
                    current_minute,
                    on_success=on_success,
                    on_finished=on_finished,
                )
            )

    try:
        transaction.on_commit(schedule)
    except Exception as exc:
        Log.warning(f"TDengine API 调用计数提交后调度失败: {exc}")
        return False
    # 有事务时 callback 会在提交后执行；此时不能提前删掉待刷写标记。
    return scheduled[0] if scheduled else True


# 同一请求的全局/路径分钟桶使用原物理键。初始化、递增、标记和索引登记在
# 单主 Redis 内按原有 TTL 原子执行；索引失败时不留下无法重试的孤立新标记。
_API_COUNT_SCRIPT = """
local ttl = tonumber(ARGV[1])
local minute = tonumber(ARGV[2])
local index = KEYS[#KEYS]
local counter_errors, index_errors = 0, 0

local function failed(response)
    return type(response) == 'table' and response.err ~= nil
end

for i = 1, (#KEYS - 1) / 2 do
    local counter = KEYS[2 * i - 1]
    local marker = KEYS[2 * i]
    local member = ARGV[2 + i]
    local result = redis.pcall('SET', counter, 1, 'EX', ttl, 'NX')
    if not failed(result) and not result then
        result = redis.pcall('INCR', counter)
    end
    if failed(result) then
        counter_errors = counter_errors + 1
    else
        local exists = redis.pcall('EXISTS', marker)
        local indexed = false
        if not failed(exists) and exists == 1 then
            indexed = redis.pcall('ZSCORE', index, member)
        end
        if failed(exists) or failed(indexed) then
            index_errors = index_errors + 1
        elseif not indexed then
            local added = redis.pcall('ZADD', index, minute, member)
            if failed(added) then
                index_errors = index_errors + 1
            else
                local expiry = redis.pcall('EXPIRE', index, ttl)
                if failed(expiry) then
                    index_errors = index_errors + 1
                else
                    local marked = redis.pcall('SET', marker, 1, 'EX', ttl, 'NX')
                    if failed(marked) then
                        index_errors = index_errors + 1
                    end
                end
            end
        end
    end
end
return {counter_errors, index_errors}
"""
_API_COUNT_SCRIPT_SHA = sha1(_API_COUNT_SCRIPT.encode(), usedforsecurity=False).hexdigest()


def _api_count_redis_client(index_key: str):
    """仅为内置 RedisCache 的标准单主客户端启用跨键原子计数。

    自定义分片、集群客户端或序列化器，以及非 Redis 缓存，保持原缓存接口。
    """
    backend = caches["default"]
    if type(backend) is not RedisCache:
        return None
    redis_backend = backend._cache
    if type(redis_backend) is not RedisCacheClient or type(redis_backend._serializer) is not RedisSerializer:
        return None
    client = get_redis_client(index_key, write=True)
    if type(client) is not redis.Redis:
        return None
    if type(client.connection_pool) not in (redis.ConnectionPool, redis.BlockingConnectionPool):
        return None
    return client


def _execute_count_script_once(client, keys: list[str], args: list[str | int]):
    """复用写连接池，避免一次已执行但响应丢失的非幂等脚本被自动重放。

    EVALSHA 未命中明确表示脚本尚未执行，此时可以安全回退 EVAL。
    Redis 5.0–5.2 的连接池借用接口仍要求命令名。
    """
    pool = client.connection_pool
    connection = pool.get_connection() if redis.VERSION >= (5, 3) else pool.get_connection("EVALSHA")
    try:
        try:
            connection.send_command("EVALSHA", _API_COUNT_SCRIPT_SHA, len(keys), *keys, *args)
            return client.parse_response(connection, "EVALSHA")
        except NoScriptError:
            connection.send_command("EVAL", _API_COUNT_SCRIPT, len(keys), *keys, *args)
            return client.parse_response(connection, "EVAL")
    except BaseException:
        connection.disconnect()
        raise
    finally:
        pool.release(connection)


def _count_api_request(path: str, current_minute: int) -> bool:
    """尝试原子递增一次 HTTP 请求；返回(False)仅表示可走兼容旧路径。

    Redis 超时等结果不确定时不再递增，避免重复计数；仪表盘仍按现有容错
    契约降级，不影响业务响应。脚本内部各桶独立捕获命令错误。
    """
    try:
        physical_index = cache.make_key(_API_COUNT_PENDING_INDEX_KEY)
        client = _api_count_redis_client(physical_index)
        if client is None:
            return False
        keys: list[str] = []
        members: list[str] = []
        for bucket in ("all", path):
            marker = _pending_marker_key(bucket, current_minute)
            keys.extend((
                cache.make_key(_api_count_key(bucket, current_minute)),
                cache.make_key(api_count_cache_key(marker)),
            ))
            members.append(cache.make_key(marker))
        try:
            errors = _execute_count_script_once(
                client, [*keys, physical_index], [CACHE_TTL_API_COUNT, current_minute, *members]
            )
        except (ClusterCrossSlotError, NoPermissionError):
            # Redis 在脚本执行前拒绝跨槽/脚本权限请求；内部命令异常已由 Lua
            # pcall 分类，因此只有明确未执行时回退逐键路径。
            return False
        if errors != [0, 0]:
            raise RuntimeError("API 计数桶或待刷写索引未完整更新")
    except Exception as exc:
        degraded_note_failure("redis-caching", exc)
    else:
        degraded_note_recovery("redis-caching")
    return True


class APICallCounterMiddleware:
    """在缓存中按分钟统计全局与各路径 API 请求数的中间件。"""

    def __init__(self, get_response):
        """使用下游请求处理器初始化中间件。

        Args:
            get_response: 下游 Django 中间件或视图可调用对象。
        """
        self.get_response = get_response

    def __call__(self, request):
        """对 ``/api`` 前缀的请求递增全局与路径级调用计数。

        Args:
            request: 传入的 Django HTTP 请求。

        Returns:
            ``get_response`` 返回的 HTTP 响应。
        """
        if request.path.startswith('/api'):
            parts = request.path.split('/', 5)
            is_plugin_static = (
                len(parts) >= 5
                and parts[1] == 'api'
                and parts[2] == 'plugins'
                and bool(parts[3])
                and parts[4] == 'static'
            )
            if not is_plugin_static:
                if not _count_api_request(_normalize_api_path(request.path), int(time.time() // 60)):
                    self.count_all_api_call()
                    self.count_api_path_call(request)
        response = self.get_response(request)
        return response

    def count_api_path_call(self, request):
        """原子递增当前分钟内请求规范化路径的调用计数。

        Args:
            request: 传入的 Django HTTP 请求。
        """
        current_minute = int(time.time() // 60)
        path = _normalize_api_path(request.path)
        # 用 cache.incr 原子递增；先 get 再 set 会在并发请求下丢计数。
        try:
            key = _api_count_key(path, current_minute)
            if not cache.add(key, 1, timeout=CACHE_TTL_API_COUNT):
                try:
                    cache.incr(key)
                except ValueError:
                    cache.set(key, 1, timeout=CACHE_TTL_API_COUNT)
            _record_pending_api_count(path, current_minute)
            degraded_note_recovery("redis-caching")
        except Exception as exc:
            degraded_note_failure("redis-caching", exc)

    def count_all_api_call(self):
        """原子递增当前分钟的全局 API 请求计数。"""
        current_minute = int(time.time() // 60)
        key = _api_count_key("all", current_minute)
        # 用 cache.incr 原子递增；先 get 再 set 会在并发请求下丢计数。
        try:
            if not cache.add(key, 1, timeout=CACHE_TTL_API_COUNT):
                try:
                    cache.incr(key)
                except ValueError:
                    cache.set(key, 1, timeout=CACHE_TTL_API_COUNT)
            _record_pending_api_count("all", current_minute)
            degraded_note_recovery("redis-caching")
        except Exception as exc:
            degraded_note_failure("redis-caching", exc)

    _persist_to_tdengine = staticmethod(_persist_to_tdengine)
