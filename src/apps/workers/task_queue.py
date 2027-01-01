"""TaskQueue — 基于 Redis list 的任务队列。

使用 LPUSH 入队、BRPOP 及原子 Lua 脚本出队，支持多队列、租约、合并去重与重试。
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from django.core.cache import cache, caches
from django.core.cache.backends.locmem import LocMemCache
from django.core.serializers.json import DjangoJSONEncoder
from redis.exceptions import TimeoutError as RedisTimeoutError
from src.util.cache_keys import (
    CACHE_TTL_WORKER_QUEUE,
    CACHE_TTL_WORKER_RESULT,
    CACHE_TTL_WORKER_SCOPED_RESULT,
)
from src.util.redis_client import get_redis_client
from src.apps.workers.contracts import TaskEnvelope
from src.apps.workers.keys import worker_claimed_queue_key, worker_delayed_queue_key, worker_queue_key, worker_result_key
from src.util.logger import Log

DEFAULT_TIMEOUT = CACHE_TTL_WORKER_RESULT  # 普通结果保留 5 分钟
SCOPED_RESULT_TTL_FIELD = "result_ttl_seconds"
MAX_DELAY_SECONDS = 24 * 60 * 60
MAX_RUNTIME_WAIT_ATTEMPTS = 6
MAX_RETRYABLE_ERROR_ATTEMPTS = 60
CLAIM_LEASE_SECONDS = 60


class WorkerQueueUnavailable(RuntimeError):
    """Worker 队列后端当前不可用时抛出的异常。"""


@dataclass(frozen=True)
class TaskDelivery:
    """已认领的在途投递任务，携带队列名、租约令牌与解码后的任务内容。"""

    queue: str
    lease: bytes
    task: dict


_PROMOTE_DUE_SCRIPT = """
local items = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, 100)
for _, item in ipairs(items) do
    if redis.call('ZREM', KEYS[1], item) == 1 then
        redis.call('LPUSH', KEYS[2], item)
    end
end
return #items
"""

_CLAIM_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000
local due = redis.call('ZRANGEBYSCORE', KEYS[3], '-inf', now, 'LIMIT', 0, 100)
for _, task in ipairs(due) do
    redis.call('LPUSH', KEYS[1], task)
    redis.call('ZREM', KEYS[3], task)
end
local expired = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', now, 'LIMIT', 0, 100)
for _, claim in ipairs(expired) do
    redis.call('LPUSH', KEYS[1], string.sub(claim, 34))
    redis.call('ZREM', KEYS[2], claim)
end
if #expired + #due > 0 then redis.call('EXPIRE', KEYS[1], ARGV[3]) end
local task = redis.call('RPOP', KEYS[1])
if not task then return {false, #expired} end
local claim = ARGV[1] .. ':' .. task
redis.call('ZADD', KEYS[2], now + tonumber(ARGV[2]), claim)
redis.call('EXPIRE', KEYS[2], ARGV[3])
return {claim, #expired}
"""

# 仅对显式请求合并去重的生产者创建预留键；
# 重试会替换自身预留，旧投递不得误删新预留。
_COALESCE_ENQUEUE_SCRIPT = """
local current = redis.call('GET', KEYS[3])
if current and current ~= ARGV[1] then return string.sub(current, 1, 36) end
if tonumber(ARGV[4]) > 0 then
    redis.call('ZADD', KEYS[2], ARGV[4], ARGV[3])
    redis.call('EXPIRE', KEYS[2], ARGV[5])
else
    redis.call('LPUSH', KEYS[1], ARGV[3])
    redis.call('EXPIRE', KEYS[1], ARGV[5])
end
redis.call('SET', KEYS[3], ARGV[2], 'EX', ARGV[5])
return string.sub(ARGV[2], 1, 36)
"""

_COALESCE_ACK_SCRIPT = """
if redis.call('ZREM', KEYS[1], ARGV[1]) == 1 then
    if redis.call('GET', KEYS[2]) == ARGV[2] then redis.call('DEL', KEYS[2]) end
end
"""

_COALESCE_RELEASE_SCRIPT = """
if redis.call('GET', KEYS[1]) == ARGV[1] then redis.call('DEL', KEYS[1]) end
"""


def _coalesce_reservation(queue: str, task_type: str, key: str) -> str:
    """构造用于合并待处理任务的 Redis 预留键。

    Args:
        queue: 队列名称。
        task_type: 任务类型标识。
        key: 生产者提供的合并作用域键。

    Returns:
        保存当前预留持有者的 Redis 键。
    """
    digest = hashlib.sha256(json.dumps([task_type, key]).encode()).hexdigest()
    return f"{worker_queue_key(queue)}:coalesce:{digest}"


def _coalesce_owner(task: dict) -> str:
    """生成任务字典对应的合并预留持有者令牌。

    Args:
        task: 包含 ``task_id`` 与 ``coalesce_token`` 的序列化任务字典。

    Returns:
        组合任务 ID 与合并令牌的持有者字符串。
    """
    return f"{task['task_id']}:{task['coalesce_token']}"


_CHECK_CLAIM = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000
local deadline = redis.call('ZSCORE', KEYS[1], ARGV[1])
if not deadline or tonumber(deadline) <= now then return 0 end
"""

_RENEW_CLAIM_SCRIPT = _CHECK_CLAIM + """
redis.call('ZADD', KEYS[1], 'XX', now + tonumber(ARGV[2]), ARGV[1])
return 1
"""

_PARK_PENDING = _CHECK_CLAIM + """
redis.call('ZADD', KEYS[2], now + tonumber(ARGV[3]), ARGV[2])
redis.call('EXPIRE', KEYS[2], ARGV[4])
if ARGV[5] ~= '' and redis.call('GET', KEYS[3]) == ARGV[5] then
    redis.call('EXPIRE', KEYS[3], ARGV[4])
end
redis.call('ZREM', KEYS[1], ARGV[1])
if redis.call('SET', KEYS[4], '1', 'NX', 'EX', ARGV[6]) then return 2 end
return 1
"""

_OWNED_CLAIM = _CHECK_CLAIM + """
if ARGV[2] ~= '' and redis.call('GET', KEYS[2]) ~= ARGV[2] then return 0 end
"""

_RESULT_WRITES = """
redis.call('SET', KEYS[3], ARGV[3], 'EX', ARGV[4])
if ARGV[5] ~= '' then redis.call('SET', KEYS[4], ARGV[5], 'EX', ARGV[6]) end
"""

_PUBLISH_RESULT = _OWNED_CLAIM + _RESULT_WRITES + "return 1"
_SETTLE_SUCCESS = _OWNED_CLAIM + _RESULT_WRITES + """
redis.call('SET', KEYS[2], '1', 'EX', ARGV[6])
if ARGV[7] ~= '' and redis.call('GET', KEYS[5]) == ARGV[7] then redis.call('DEL', KEYS[5]) end
redis.call('ZREM', KEYS[1], ARGV[1])
return 1
"""

_REQUEUE = _OWNED_CLAIM + """
if ARGV[3] ~= '' then
    local current = redis.call('GET', KEYS[5])
    if current and current ~= ARGV[3] then return 0 end
    redis.call('SET', KEYS[5], ARGV[4], 'EX', ARGV[7])
end
if tonumber(ARGV[6]) > 0 then
    redis.call('ZADD', KEYS[4], now + tonumber(ARGV[6]), ARGV[5])
    redis.call('EXPIRE', KEYS[4], ARGV[7])
else
    redis.call('LPUSH', KEYS[3], ARGV[5])
    redis.call('EXPIRE', KEYS[3], ARGV[7])
end
redis.call('ZREM', KEYS[1], ARGV[1])
if ARGV[8] ~= '' and redis.call('GET', KEYS[6]) == ARGV[8] then
    redis.call('DEL', KEYS[6])
end
return 1
"""


def _redis():
    """返回底层 Redis 客户端，兼容 Django 原生 RedisCache 与旧版 django-redis。

    ``cache.client.get_client()`` 仅在第三方 ``django-redis`` 后端可用，而
    Django 原生 ``RedisCache`` 暴露 ``cache._cache.get_client()``。本辅助函数
    屏蔽后端差异，保证队列操作在不同缓存配置下正常工作。

    Returns:
        可写的 Redis 客户端实例。
    """
    return get_redis_client(write=True)


class TaskQueue:
    """提供任务入队、认领、确认及结果查询的静态队列接口。"""

    @staticmethod
    def reservation(delivery: TaskDelivery) -> tuple[str, str]:
        """返回投递对应的合并预留键与合并属主令牌；非合并任务返回空串对。"""
        task = delivery.task
        if not task.get("coalesce_key") or not task.get("coalesce_token"):
            return "", ""
        return _coalesce_reservation(delivery.queue, task["task_type"], task["coalesce_key"]), _coalesce_owner(task)

    @staticmethod
    def enqueue(
        queue: str,
        task_type: str,
        payload: dict,
        *,
        task_id: str | None = None,
        idempotency_key: str | None = None,
        source_dlq_task_id: str | None = None,
        delay_seconds: int = 0,
        runtime_wait_attempts: int = 0,
        retryable_error_attempts: int = 0,
        coalesce_key: str | None = None,
        coalesce_from_token: str | None = None,
        producer_plugin_id: str = "",
        delivery: TaskDelivery | None = None,
        lock=None,
    ) -> str:
        """将任务入队至 ``queue`` 并返回任务 ID。

        显式 ``coalesce_key`` 会合并同一队列、任务类型与作用域内尚未确认的投递；
        仅用于可重新读取权威状态的周期补偿任务，不替代业务幂等。

        Args:
            queue: 目标队列名称。
            task_type: 已注册的任务类型标识。
            payload: 可 JSON 序列化的任务载荷字典。
            task_id: 可选的显式 UUID 任务 ID。
            idempotency_key: 可选幂等键，默认使用 ``task_id``。
            source_dlq_task_id: 重放死信任务时的来源死信 ID。
            delay_seconds: 任务可被认领前的延迟秒数。
            runtime_wait_attempts: 当前插件运行时等待延后次数。
            retryable_error_attempts: 当前可重试错误延后次数。
            coalesce_key: 用于合并未确认投递的可选键。
            coalesce_from_token: 重试合并任务时携带的原投递令牌。

        Returns:
            规范化的任务 ID 字符串（或已存在的合并任务 ID）。

        Raises:
            ValueError: 数值、UUID 或合并参数非法时抛出。
            WorkerQueueUnavailable: 写入 Redis 失败时抛出。
        """
        if isinstance(delay_seconds, bool) or not isinstance(delay_seconds, int):
            raise ValueError("delay_seconds 必须是整数")
        if not 0 <= delay_seconds <= MAX_DELAY_SECONDS:
            raise ValueError(f"delay_seconds 必须在 0 到 {MAX_DELAY_SECONDS} 之间")
        if (
            isinstance(runtime_wait_attempts, bool)
            or not isinstance(runtime_wait_attempts, int)
            or not 0 <= runtime_wait_attempts <= MAX_RUNTIME_WAIT_ATTEMPTS
        ):
            raise ValueError(
                f"runtime_wait_attempts 必须在 0 到 {MAX_RUNTIME_WAIT_ATTEMPTS} 之间"
            )
        if (
            isinstance(retryable_error_attempts, bool)
            or not isinstance(retryable_error_attempts, int)
            or not 0 <= retryable_error_attempts <= MAX_RETRYABLE_ERROR_ATTEMPTS
        ):
            raise ValueError(
                "retryable_error_attempts 必须在 0 到 "
                f"{MAX_RETRYABLE_ERROR_ATTEMPTS} 之间"
            )
        if coalesce_key is not None and (
            type(coalesce_key) is not str or not coalesce_key or len(coalesce_key) > 256
        ):
            raise ValueError("coalesce_key must be a nonempty string of at most 256 characters")
        if coalesce_from_token is not None and (
            coalesce_key is None or task_id is None or type(coalesce_from_token) is not str
            or len(coalesce_from_token) != 32
        ):
            raise ValueError("coalesce retry must identify the original delivery")
        task_id = str(task_id or uuid.uuid4())
        try:
            parsed_task_id = uuid.UUID(task_id)
            if coalesce_key is not None and str(parsed_task_id) != task_id:
                raise ValueError("coalesced task_id must use canonical UUID form")
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError("task_id 必须是合法 UUID") from exc
        envelope = TaskEnvelope(
            task_id=task_id,
            queue=queue,
            task_type=task_type,
            payload=payload,
            idempotency_key=idempotency_key or task_id,
        )
        queue_key = worker_queue_key(queue)
        delayed_key = worker_delayed_queue_key(queue) if delay_seconds else ""
        serialized = {
            "task_id": envelope.task_id,
            "queue": envelope.queue,
            "task_type": envelope.task_type,
            "payload": envelope.payload,
            "idempotency_key": envelope.idempotency_key,
            "schema_version": envelope.schema_version,
            "ready_at_ms": int((time.time() + delay_seconds) * 1000),
        }
        if producer_plugin_id:
            serialized["producer_plugin_id"] = producer_plugin_id
        if source_dlq_task_id:
            serialized["source_dlq_task_id"] = str(source_dlq_task_id)
        if runtime_wait_attempts:
            serialized["runtime_wait_attempts"] = runtime_wait_attempts
        if retryable_error_attempts:
            serialized["retryable_error_attempts"] = retryable_error_attempts
        if coalesce_key is not None:
            serialized["coalesce_key"] = coalesce_key
            serialized["coalesce_token"] = uuid.uuid4().hex
        encoded = json.dumps(serialized)
        try:
            redis_client = _redis()
            if delivery is not None:
                key, value = TaskQueue._lock_args(lock)
                previous_key, previous_token = TaskQueue.reservation(delivery)
                if not redis_client.eval(
                    _REQUEUE, 6, worker_claimed_queue_key(delivery.queue), key, queue_key,
                    worker_delayed_queue_key(queue),
                    _coalesce_reservation(queue, task_type, coalesce_key) if coalesce_key else "", previous_key,
                    delivery.lease, value, f"{task_id}:{coalesce_from_token}" if coalesce_key else "",
                    _coalesce_owner(serialized) if coalesce_key else "", encoded, delay_seconds,
                    CACHE_TTL_WORKER_QUEUE, previous_token,
                ):
                    raise WorkerQueueUnavailable("任务已失去重新投递权限")
            elif coalesce_key is not None:
                owner = _coalesce_owner(serialized)
                previous = f"{task_id}:{coalesce_from_token}" if coalesce_from_token else ""
                result = redis_client.eval(
                    _COALESCE_ENQUEUE_SCRIPT, 3, queue_key, worker_delayed_queue_key(queue),
                    _coalesce_reservation(queue, task_type, coalesce_key),
                    previous, owner, encoded, time.time() + delay_seconds if delay_seconds else 0,
                    CACHE_TTL_WORKER_QUEUE,
                )
                existing_id = result.decode() if isinstance(result, bytes) else str(result)
                if existing_id != task_id:
                    return existing_id
            elif delay_seconds:
                redis_client.zadd(
                    delayed_key,
                    {encoded: time.time() + delay_seconds},
                )
                redis_client.expire(delayed_key, CACHE_TTL_WORKER_QUEUE)
            else:
                redis_client.lpush(queue_key, encoded)
            if delivery is None:
                redis_client.expire(queue_key, CACHE_TTL_WORKER_QUEUE)
        except Exception as exc:
            raise WorkerQueueUnavailable(
                f"worker queue {queue} unavailable ({type(exc).__name__})"
            ) from exc
        Log.debug(
            f"Worker enqueue: queue={queue} key={delayed_key or queue_key} "
            f"task_id={task_id} task_type={task_type} delay={delay_seconds}"
        )
        return task_id

    @staticmethod
    def _promote_due(queue: str) -> int:
        """将 ``queue`` 中已到期的延迟任务提升至就绪队列。

        Args:
            queue: 待提升的队列名称。

        Returns:
            提升到就绪队列的延迟任务数量。
        """
        redis_client = _redis()
        return int(redis_client.eval(
            _PROMOTE_DUE_SCRIPT,
            2,
            worker_delayed_queue_key(queue),
            worker_queue_key(queue),
            time.time(),
        ) or 0)

    @staticmethod
    def dequeue(queue: str, timeout: int = 5) -> dict | None:
        """阻塞等待从 ``queue`` 弹出任务，超时返回 ``None``。

        Args:
            queue: 要出队的队列名称。
            timeout: BRPOP 最大阻塞秒数。

        Returns:
            解码后的任务字典；超时时返回 ``None``。

        Raises:
            WorkerQueueUnavailable: 提升或出队过程中 Redis 失败时抛出。
        """
        try:
            TaskQueue._promote_due(queue)
            result = _redis().brpop(worker_queue_key(queue), timeout=timeout)
            if result is None:
                return None
            _, data = result
            if isinstance(data, bytes):
                data = data.decode("utf-8", "replace")
            task = json.loads(data)
            if isinstance(task, dict) and task.get("coalesce_key") and task.get("coalesce_token"):
                _redis().eval(
                    _COALESCE_RELEASE_SCRIPT, 1,
                    _coalesce_reservation(queue, task["task_type"], task["coalesce_key"]),
                    _coalesce_owner(task),
                )
            return task
        except RedisTimeoutError:
            return None
        except Exception as exc:
            raise WorkerQueueUnavailable(
                f"worker queue {queue} unavailable ({type(exc).__name__})"
            ) from exc

    @staticmethod
    def claim(queue: str, timeout: int = 5, *, on_idle: Callable[[], None] | None = None) -> TaskDelivery | None:
        """原子提升到期延迟任务、回收过期租约并认领一个任务。

        Args:
            queue: 要认领任务的队列名称。
            timeout: 返回 ``None`` 前等待任务的最大秒数。
            on_idle: 第一次未认领任务时、等待前执行的回调。

        Returns:
            携带租约任务的 ``TaskDelivery``；超时时返回 ``None``。

        Raises:
            WorkerQueueUnavailable: 认领过程中 Redis 失败时抛出。
        """
        ready = worker_queue_key(queue)
        claimed = worker_claimed_queue_key(queue)
        delayed = worker_delayed_queue_key(queue)
        deadline = time.monotonic() + timeout
        try:
            client = _redis()
            while True:
                raw_result = client.eval(
                    _CLAIM_SCRIPT, 3, ready, claimed, delayed, uuid.uuid4().hex,
                    CLAIM_LEASE_SECONDS, CACHE_TTL_WORKER_QUEUE,
                )
                reclaimed = 0
                if isinstance(raw_result, (list, tuple)):
                    lease = raw_result[0] if raw_result else None
                    reclaimed = int(raw_result[1] or 0) if len(raw_result) > 1 else 0
                else:
                    lease = raw_result
                if reclaimed > 0:
                    Log.warning(
                        f"Worker claim: reclaimed {reclaimed} expired lease(s) on queue={queue}"
                    )
                if lease:
                    lease = lease if isinstance(lease, bytes) else lease.encode('utf-8')
                    try:
                        task = json.loads(lease[33:])
                    except (ValueError, UnicodeError):
                        task = None
                    if isinstance(task, dict):
                        return TaskDelivery(queue, lease, task)
                    client.zrem(claimed, lease)
                    Log.error(f"Worker: invalid task envelope on queue {queue}")
                if on_idle is not None:
                    idle = on_idle
                    on_idle = None
                    idle()
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                time.sleep(min(0.5, remaining))
        except Exception as exc:
            raise WorkerQueueUnavailable(f"worker queue {queue} unavailable ({type(exc).__name__})") from exc

    @staticmethod
    def renew(delivery: TaskDelivery) -> bool:
        """延长在途投递任务的认领租约。

        Args:
            delivery: 之前认领的 ``TaskDelivery`` 实例。

        Returns:
            租约仍存在且续期成功时返回 ``True``，否则返回 ``False``。
        """
        return bool(_redis().eval(
            _RENEW_CLAIM_SCRIPT, 1, worker_claimed_queue_key(delivery.queue),
            delivery.lease, CLAIM_LEASE_SECONDS,
        ))

    @staticmethod
    def park_unconfirmed(delivery: TaskDelivery, original_task_id: str) -> int:
        """原子保留同一投递和合并令牌；返回下次核对的等待秒数。"""
        task = dict(delivery.task)
        count = task.get("execution_wait_attempts", 0)
        count = min(count, 3) if type(count) is int and count >= 0 else 0
        delay = min(120 * 2 ** count, 900)
        task.update(execution_wait_attempts=count + 1, ready_at_ms=int((time.time() + delay) * 1000))
        reservation, token = TaskQueue.reservation(delivery)
        code = _redis().eval(
            _PARK_PENDING, 4, worker_claimed_queue_key(delivery.queue), worker_delayed_queue_key(delivery.queue),
            reservation, worker_result_key("execution-notice:" + original_task_id), delivery.lease,
            json.dumps(task), delay, CACHE_TTL_WORKER_QUEUE, token, 1800,
        )
        if not code:
            raise WorkerQueueUnavailable("任务已失去等待核对的投递权")
        if code == 2:
            Log.warning("Worker 等待原执行完成或核对 task_id={} next_check_s={}", original_task_id, delay)
        return delay

    @staticmethod
    def acknowledge(delivery: TaskDelivery) -> None:
        """移除已完成投递的租约，并释放对应的合并预留键。

        Args:
            delivery: 已处理完成的 ``TaskDelivery`` 实例。
        """
        task = delivery.task
        if task.get("coalesce_key") and task.get("coalesce_token"):
            _redis().eval(
                _CHECK_CLAIM + _COALESCE_ACK_SCRIPT, 2,
                worker_claimed_queue_key(delivery.queue),
                _coalesce_reservation(delivery.queue, task["task_type"], task["coalesce_key"]),
                delivery.lease, _coalesce_owner(task),
            )
        else:
            _redis().eval(_CHECK_CLAIM + "return redis.call('ZREM', KEYS[1], ARGV[1])",
                          1, worker_claimed_queue_key(delivery.queue), delivery.lease)

    @staticmethod
    def check_owner(delivery: TaskDelivery, lock=None) -> None:
        """核对投递租约（及可选执行锁）仍归当前 worker 所有。

        Raises:
            WorkerQueueUnavailable: 租约或执行权已失效。
        """
        key, value = TaskQueue._lock_args(lock)
        if not _redis().eval(_OWNED_CLAIM + "return 1", 2,
                             worker_claimed_queue_key(delivery.queue), key, delivery.lease, value):
            raise WorkerQueueUnavailable("任务租约已失效")

    @staticmethod
    def _lock_args(lock):
        """把执行锁规范化为 Redis 脚本参数；本地缓存后端就地核对属主。

        Raises:
            WorkerQueueUnavailable: 本地缓存后端上锁属主不匹配。
        """
        if not lock:
            return "", b""
        key, owner = lock
        backend = caches["default"]
        if isinstance(backend, LocMemCache):
            if cache.get(key) != owner:
                raise WorkerQueueUnavailable("任务执行权已失效")
            return "", b""
        return cache.make_key(key), backend._cache._serializer.dumps(owner)

    @staticmethod
    def set_result(task_id: str, result: dict, *, ttl: int = DEFAULT_TIMEOUT, receipt_key: str = "",
                   delivery: TaskDelivery | None = None, lock=None, settle: bool = False) -> bool | None:
        """将任务执行结果写入缓存供 API 查询。

        Args:
            task_id: 任务 ID。
            result: 可 JSON 序列化的结果字典。
            ttl: 缓存过期秒数。
        """
        if settle and (
            not delivery or not lock or not receipt_key or task_id != delivery.task.get("task_id")
            or result.get("status") != "ok" or delivery.task.get("source_dlq_task_id")
        ):
            raise ValueError("仅可原子确认当前非死信投递的成功结果")
        key = worker_result_key(task_id)
        encoded = json.dumps(result, cls=DjangoJSONEncoder)
        if delivery is not None:
            from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY
            backend = caches["default"]
            if not isinstance(backend, LocMemCache):
                lock_key, value = TaskQueue._lock_args(lock)
                serializer = backend._cache._serializer
                keys = [worker_claimed_queue_key(delivery.queue), lock_key, cache.make_key(key),
                        cache.make_key(receipt_key) if receipt_key else ""]
                args = [delivery.lease, value, serializer.dumps(encoded), ttl,
                        serializer.dumps(task_id) if receipt_key else b"", CACHE_TTL_WORKER_IDEMPOTENCY]
                script = _PUBLISH_RESULT
                if settle and lock and receipt_key:
                    reservation, token = TaskQueue.reservation(delivery)
                    keys.append(reservation)
                    args.append(token)
                    script = _SETTLE_SUCCESS
                if not _redis().eval(script, len(keys), *keys, *args):
                    raise WorkerQueueUnavailable("拒绝写入过期任务结果")
                return script == _SETTLE_SUCCESS
            TaskQueue.check_owner(delivery, lock)
        if receipt_key:
            from src.util.cache_keys import CACHE_TTL_WORKER_IDEMPOTENCY

            backend = caches["default"]
            if isinstance(backend, LocMemCache):
                backend.set(receipt_key, task_id, timeout=CACHE_TTL_WORKER_IDEMPOTENCY)
                backend.set(key, encoded, timeout=ttl)
                return
            serializer = backend._cache._serializer
            with get_redis_client(key, write=True).pipeline(transaction=True) as pipeline:
                pipeline.set(cache.make_key(key), serializer.dumps(encoded), ex=ttl)
                pipeline.set(cache.make_key(receipt_key), serializer.dumps(task_id), ex=CACHE_TTL_WORKER_IDEMPOTENCY)
                pipeline.execute()
        else:
            cache.set(key, encoded, timeout=ttl)

    @staticmethod
    def reserve_result(
        task_id: str,
        result: dict,
        *,
        ttl: int = DEFAULT_TIMEOUT,
    ) -> bool:
        """在 ``task_id`` 尚无结果时原子创建结果占位。

        Args:
            task_id: 任务 ID。
            result: 初始占位结果字典。
            ttl: 缓存过期秒数。

        Returns:
            成功创建占位返回 ``True``；已存在结果时返回 ``False``。
        """
        return bool(cache.add(
            worker_result_key(task_id),
            json.dumps(result, cls=DjangoJSONEncoder),
            timeout=ttl,
        ))

    @staticmethod
    def scoped_result_ttl(result: dict) -> int | None:
        """读取可信作用域声明并经过校验的结果 TTL 覆盖值。

        返回 ``None`` 表示调用方应继续使用默认结果 TTL。布尔值、非整数、
        无延长意义的值及超过幂等窗口的值都会被拒绝，防止缓存内容被篡改后
        产生无限期结果键。

        Args:
            result: 可能包含 ``scope`` 映射的结果字典。

        Returns:
            通过校验的 TTL 秒数；缺失或非法时返回 ``None``。
        """
        scope = result.get("scope") if isinstance(result, dict) else None
        if not isinstance(scope, dict):
            return None
        ttl = scope.get(SCOPED_RESULT_TTL_FIELD)
        if type(ttl) is not int:
            return None
        if not DEFAULT_TIMEOUT < ttl <= CACHE_TTL_WORKER_SCOPED_RESULT:
            return None
        return ttl

    @staticmethod
    def get_result(task_id: str) -> dict | None:
        """获取 ``task_id`` 对应的缓存任务结果字典。

        Args:
            task_id: 任务 ID。

        Returns:
            解码后的结果字典；不存在时返回 ``None``。
        """
        data = cache.get(worker_result_key(task_id))
        if data is None:
            return None
        return json.loads(data)

    @staticmethod
    def delete_result(task_id: str) -> None:
        """删除尚未对外生效的任务结果占位。

        Args:
            task_id: 要清理缓存结果的任务 ID。
        """
        cache.delete(worker_result_key(task_id))

    @staticmethod
    def queue_length(queue: str) -> int:
        """返回 ``queue`` 中等待消费的就绪任务数量。

        Args:
            queue: 要查询的队列名称。

        Returns:
            当前 Redis list 长度；无法查询 Redis 时返回 ``0``。
        """
        try:
            return _redis().llen(worker_queue_key(queue))
        except Exception:
            return 0


_handler_registry: dict[str, Callable] = {}
_terminal_failure_handler_registry: dict[str, Callable] = {}
_handler_owners: dict[str, str] = {}
_handler_lanes: dict[str, str] = {}


def handler_lane(task_type: str) -> str:
    """返回任务类型注册时声明的处理泳道；未声明返回空串。"""
    return _handler_lanes.get(task_type, "")


def register_handler(task_type: str, handler: Callable, *, owner: str = "", lane: str = ""):
    """注册任务处理器并返回 ``handler``。

    插件 SDK 的 ``host_register_worker_handler`` 会调用此显式函数；
    内置代码也可使用下方的 ``@task_handler`` 装饰器。

    Args:
        task_type: 要注册的任务类型标识。
        handler: 处理对应任务的可调用对象。
        owner: 可选的宿主登记所有者标识（如插件 ID）。

    Returns:
        已注册的 ``handler`` 可调用对象。

    Raises:
        ValueError: ``task_type`` 去除空白后为空时抛出。
        TypeError: ``handler`` 不可调用时抛出。
    """
    task_name = str(task_type or '').strip()
    if not task_name:
        raise ValueError("task_type 不能为空")
    if not callable(handler):
        raise TypeError("handler 必须可调用")
    _handler_registry[task_name] = handler
    _handler_lanes[task_name] = lane
    normalized_owner = str(owner or "").strip()
    if normalized_owner:
        _handler_owners[task_name] = normalized_owner
    else:
        _handler_owners.pop(task_name, None)
    return handler


def unregister_handler(task_type: str, *, expected_handler: Callable | None = None) -> bool:
    """注销任务处理器（若存在且匹配）。

    Args:
        task_type: 要移除的任务类型标识。
        expected_handler: 可选的可调用对象身份守卫；不匹配时跳过移除。

    Returns:
        确实移除了已有处理器时返回 ``True``，否则返回 ``False``。
    """
    task_name = str(task_type or '').strip()
    if not task_name:
        return False
    current = _handler_registry.get(task_name)
    if current is None:
        return False
    if expected_handler is not None and current is not expected_handler:
        return False
    _handler_registry.pop(task_name, None)
    _handler_lanes.pop(task_name, None)
    _terminal_failure_handler_registry.pop(task_name, None)
    _handler_owners.pop(task_name, None)
    return True


def register_terminal_failure_handler(
    task_type: str,
    handler: Callable,
    *,
    owner: str = "",
):
    """为已注册任务声明宿主管理的重试耗尽回调。

    Args:
        task_type: 已预先注册的任务类型标识。
        handler: 接收载荷与终态失败元数据的回调函数。
        owner: 所有者标识，必须与任务处理器已登记的所有者一致。

    Returns:
        已注册的终态失败回调 ``handler``。

    Raises:
        ValueError: ``task_type`` 未注册或已注册过终态失败回调时抛出。
        TypeError: ``handler`` 不可调用时抛出。
        PermissionError: ``owner`` 与任务处理器所有者不一致时抛出。
    """
    task_name = str(task_type or "").strip()
    if not task_name or task_name not in _handler_registry:
        raise ValueError("Worker handler must be registered first")
    if not callable(handler):
        raise TypeError("terminal failure handler 必须可调用")
    normalized_owner = str(owner or "").strip()
    registered_owner = _handler_owners.get(task_name, "")
    if normalized_owner != registered_owner:
        raise PermissionError("terminal failure handler owner differs")
    if task_name in _terminal_failure_handler_registry:
        raise ValueError("terminal failure handler is already registered")
    _terminal_failure_handler_registry[task_name] = handler
    return handler


def unregister_handlers_by_owner(owner: str) -> tuple[str, ...]:
    """移除指定插件运行时名下的全部处理器。

    所有权记录由宿主侧表维护而非可调用对象可变属性，防止插件代码
    冒领或清除其他插件的注册条目。

    Args:
        owner: 宿主登记的所有者标识。

    Returns:
        被移除的任务类型标识元组。
    """
    normalized_owner = str(owner or "").strip()
    if not normalized_owner:
        return ()
    removed = tuple(
        task_name
        for task_name, registered_owner in tuple(_handler_owners.items())
        if registered_owner == normalized_owner
    )
    for task_name in removed:
        _handler_registry.pop(task_name, None)
        _handler_lanes.pop(task_name, None)
        _terminal_failure_handler_registry.pop(task_name, None)
        _handler_owners.pop(task_name, None)
    return removed


def task_handler(task_type: str):
    """创建将函数注册为 Worker 任务处理器的装饰器。

    Args:
        task_type: 要绑定的任务类型标识。

    Returns:
        注册目标可调用对象并原样返回的装饰器。
    """
    def decorator(func: Callable):
        """将 ``func`` 注册到外层 ``task_type`` 下。

        Args:
            func: 要注册为任务处理器的可调用对象。

        Returns:
            已注册的可调用对象。
        """
        return register_handler(task_type, func)
    return decorator


def get_handler(task_type: str) -> Callable | None:
    """查找 ``task_type`` 对应的已注册任务处理器。

    Args:
        task_type: 任务类型标识。

    Returns:
        已注册的处理器可调用对象；未找到时返回 ``None``。
    """
    return _handler_registry.get(task_type)


def get_handler_owner(task_type: str) -> str:
    """返回 Worker 任务处理器的宿主登记所有者。

    所有权由宿主侧维护，插件代码无法伪造或修改；Worker 端口仅用它
    区分同一插件的遗留运行时与跨插件抢占。

    Args:
        task_type: 任务类型标识。

    Returns:
        规范化的所有者字符串；无主或未知时返回 ``""``。
    """
    return _handler_owners.get(str(task_type or "").strip(), "")


def get_terminal_failure_handler(task_type: str) -> Callable | None:
    """查找 ``task_type`` 对应的终态失败回调。

    Args:
        task_type: 任务类型标识。

    Returns:
        已注册的终态失败回调函数；不存在时返回 ``None``。
    """
    return _terminal_failure_handler_registry.get(task_type)


def get_all_handlers() -> dict[str, Callable]:
    """返回当前所有已注册任务处理器的浅拷贝。

    Returns:
        任务类型字符串到处理器可调用对象的映射字典。
    """
    return dict(_handler_registry)
