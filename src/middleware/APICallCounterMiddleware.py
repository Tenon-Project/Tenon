import base64
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore

from django.core.cache import cache
from django.db import transaction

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
# 待刷写索引基数上限：故障 / 路径基数膨胀使成员超上限时，丢弃最旧超额部分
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
    """把同行异常压成一行、截断到 200 字符的失败摘要（不落连接串/凭证）。"""
    text = " ".join(str(exc).split()) or type(exc).__name__
    return f"{type(exc).__name__}: {text[:200]}"


class _DegradedLogState:
    """降级日志节流状态（组件 → 最近一次 WARNING 时间戳 + 是否曾降级）。

    组件键有界（LRU 淘汰），防止异常态下键集合无界膨胀；同一组件只保留
    一个时间戳条目，不跨请求累计其他状态。
    """

    def __init__(self) -> None:
        self._rewarn_at: dict[str, float] = {}
        self._degraded: set[str] = set()

    def note_failure(self, component: str, summary: str) -> bool:
        """登记一次降级失败，返回本条是否应当打 WARNING。

        首条、或距上一次 WARNING 超过 5 分钟才打；其余返回 False 静默。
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
        """组件恢复正常；若之前处于降级态则打一条恢复 INFO 并返回 True。"""
        if component not in self._degraded:
            return False
        self._rewarn_at.pop(component, None)
        self._degraded.discard(component)
        Log.info(f"[degraded] {component} 已恢复")
        return True

    def _evict(self) -> None:
        while len(self._rewarn_at) > _DEGRADED_STATE_MAX_COMPONENTS:
            oldest = min(self._rewarn_at, key=self._rewarn_at.get)
            self._rewarn_at.pop(oldest, None)
            self._degraded.discard(oldest)

    def reset(self) -> None:
        """测试间清空状态。"""
        self._rewarn_at.clear()
        self._degraded.clear()


_degraded_log_state = _DegradedLogState()


def degraded_note_failure(component: str, exc: BaseException) -> bool:
    """记录一次热路径降级失败；返回是否实际打了 WARNING（便于测试断言）。"""
    return _degraded_log_state.note_failure(component, _summary_of(exc))


def degraded_note_recovery(component: str) -> bool:
    """记录组件从降级恢复到 healthy；返回之前是否处于降级态。"""
    return _degraded_log_state.note_recovery(component)


def degraded_reset_state() -> None:
    """清空降级节流状态（测试隔离用）。"""
    _degraded_log_state.reset()


def _normalize_api_path(path: str) -> str:
    """将对象票据请求聚合到固定路径，避免计数存储包含票据。"""
    from src.apps.s3_storage.tickets import OBJECT_PROXY_PREFIX

    if path and path.startswith(OBJECT_PROXY_PREFIX):
        return OBJECT_PROXY_PREFIX
    value = str(path or "all")[:256]
    return value or "all"


def _api_count_key(path: str, current_minute: int) -> str:
    if path == "all":
        return f"{CACHE_PREFIX_API_COUNT}{current_minute}"
    return api_count_cache_key(f"{CACHE_PREFIX_API_COUNT}{_normalize_api_path(path)}:{current_minute}")


def _pending_marker_key(path: str, current_minute: int) -> str:
    encoded_path = base64.urlsafe_b64encode(_normalize_api_path(path).encode("utf-8")).decode("ascii").rstrip("=")
    return f"{_API_COUNT_PENDING_PREFIX}{int(current_minute)}:{encoded_path}"


def _flush_lock_key(marker_key: str) -> str:
    return api_count_cache_key(f"{_API_COUNT_FLUSH_LOCK_PREFIX}{marker_key[len(_API_COUNT_PENDING_PREFIX):]}")


def _pending_redis_client():
    """返回 Redis 原生客户端，用有序索引枚举待刷新的分钟桶。

    生产缓存后端固定为 Django RedisCache；测试或显式降级后端没有这个能力时
    返回 None，实时缓存计数仍可正常工作，只是不承诺 TDengine 历史落盘。
    """
    try:
        return get_redis_client(cache.make_key(_API_COUNT_PENDING_INDEX_KEY), write=True)
    except Exception as exc:
        # 热路径：Redis 故障期间每个请求都会命中，走共享节流器避免日志洪泛
        degraded_note_failure("redis-caching", exc)
        return None


def _record_pending_api_count(path: str, current_minute: int) -> None:
    """原子登记一个待持久化的 ``(路径, 分钟)`` 桶。

    标记使用普通缓存键做 TTL 回收，Redis ZSET 只做可并发枚举的索引；同一
    分钟内的重复请求仅有第一次会写入索引，因此不会把每个 API 请求转成一次
    TDengine 写入。索引自身的 72h 陈旧桶清扫与基数上限由 flush 轮（单实例
    scheduler）维护，见 ``_sweep_stale_pending_index``。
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
        # 索引写入失败时撤销 marker，下一次请求可重新登记，不能把历史写入
        # 永久卡在一个无索引的本地标记上。
        cache.delete(api_count_cache_key(marker_key))
        degraded_note_failure("redis-caching", exc)


def _marker_from_physical_key(physical_marker_key: str) -> str | None:
    try:
        physical_prefix = cache.make_key(_API_COUNT_PENDING_PREFIX)
    except Exception:
        return None
    if not physical_marker_key.startswith(physical_prefix):
        return None
    return f"{_API_COUNT_PENDING_PREFIX}{physical_marker_key[len(physical_prefix):]}"


def _parse_pending_marker(marker_key: str) -> tuple[int, str] | None:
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
    """清理待刷写索引中永不可落盘 / 超基数的陈旧成员，返回清理条数。

    每轮 flush 前调用（单实例 scheduler 路径）：
    1) score 早于 ``current_minute - RETENTION`` 的桶——分钟聚合键 TTL 仅 2h，
       更老的桶聚合值必然已过期，保留在索引里只会把 zset 撑大；
    2) 索引基数超 ``MAX_MEMBERS`` 时，按最旧分数逐批 ``zpopmin`` 丢弃超额部分。
       按分数（分钟）丢弃最早过期的桶，最新的数据优先保留；
    3) 触顶丢弃事件经共享降级节流器打 WARNING（首条 + 5 分钟补发 + 恢复 INFO），
       避免 30s 一轮的 flush 把超限状态放大成日志洪泛。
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
    """重置索引触顶丢弃的节流时戳（测试隔离用）。"""
    global _PENDING_INDEX_CAP_REWARN_AT
    _PENDING_INDEX_CAP_REWARN_AT = 0.0


def flush_pending_api_call_counts(*, now: float | None = None) -> int:
    """将已关闭分钟桶异步写入 TDengine，返回本轮成功入队数量。

    该函数仅由单实例 scheduler 调用。每轮先清扫 72h 前的陈旧索引成员并做
    基数上限裁剪（见 ``_sweep_stale_pending_index``），随后只读取 Redis
    聚合后的最终分钟值，TDengine 写入仍通过有界单线程执行器完成，避免
    数据库 I/O 落在 HTTP 路径。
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
            _remove_pending_api_count(marker_key, physical_marker_key)

        def release_lock(lock_key: str = lock_key) -> None:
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


class APICallCounterMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path.startswith('/api'):
            self.count_all_api_call()
            self.count_api_path_call(request)
        response = self.get_response(request)
        return response

    def count_api_path_call(self, request):
        current_minute = int(time.time() // 60)
        path = _normalize_api_path(request.path)
        # 用 cache.incr 原子递增，先 get 再 set 会在并发请求下丢计数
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
        current_minute = int(time.time() // 60)
        key = _api_count_key("all", current_minute)
        # 用 cache.incr 原子递增，先 get 再 set 会在并发请求下丢计数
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
