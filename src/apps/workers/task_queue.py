"""TaskQueue — 基于 Redis list 的简单任务队列。

使用 LPUSH 入队、BRPOP 出队，支持多队列和重试。
"""
from __future__ import annotations

import hashlib
import json
import time
import uuid
from dataclasses import dataclass
from typing import Callable

from django.core.cache import cache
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
    """Worker 队列后端当前不可用。"""


@dataclass(frozen=True)
class TaskDelivery:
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

# Reservations exist only for producers that explicitly request coalescing.
# A retry replaces its own reservation; an older delivery cannot release it.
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
    digest = hashlib.sha256(json.dumps([task_type, key]).encode()).hexdigest()
    return f"{worker_queue_key(queue)}:coalesce:{digest}"


def _coalesce_owner(task: dict) -> str:
    return f"{task['task_id']}:{task['coalesce_token']}"


_RENEW_CLAIM_SCRIPT = """
local clock = redis.call('TIME')
local now = tonumber(clock[1]) + tonumber(clock[2]) / 1000000
return redis.call('ZADD', KEYS[1], 'XX', 'CH', now + tonumber(ARGV[2]), ARGV[1])
"""


def _redis():
    """返回底层 Redis 客户端，兼容 Django 4.2 原生 RedisCache 与旧版 django-redis。

    ``cache.client.get_client()`` 仅在第三方 ``django-redis`` 后端上可用；
    Django 原生 ``RedisCache`` 暴露 ``cache._cache.get_client()``。本辅助隐藏差异，
    避免在不同后端下 ``Worker dequeue error: 'RedisCache' object has no attribute 'client'``。
    """
    return get_redis_client(write=True)


class TaskQueue:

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
    ) -> str:
        """入队并返回任务 ID。

        显式 coalesce_key 合并同一队列、任务类型和作用域内尚未确认的投递；
        仅用于周期补偿等可重新读取权威状态的任务，不替代业务幂等。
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
        }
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
            if coalesce_key is not None:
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
            redis_client.expire(queue_key, CACHE_TTL_WORKER_QUEUE)
        except Exception as exc:
            raise WorkerQueueUnavailable(
                f"worker queue {queue} unavailable ({type(exc).__name__})"
            ) from exc
        Log.info(
            f"Worker enqueue: queue={queue} key={delayed_key or queue_key} "
            f"task_id={task_id} task_type={task_type} delay={delay_seconds}"
        )
        return task_id

    @staticmethod
    def _promote_due(queue: str) -> int:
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
        """阻塞出队，超时返回 None"""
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
    def claim(queue: str, timeout: int = 5) -> TaskDelivery | None:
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
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    return None
                time.sleep(min(0.5, remaining))
        except Exception as exc:
            raise WorkerQueueUnavailable(f"worker queue {queue} unavailable ({type(exc).__name__})") from exc

    @staticmethod
    def renew(delivery: TaskDelivery) -> bool:
        return bool(_redis().eval(
            _RENEW_CLAIM_SCRIPT, 1, worker_claimed_queue_key(delivery.queue),
            delivery.lease, CLAIM_LEASE_SECONDS,
        ))

    @staticmethod
    def acknowledge(delivery: TaskDelivery) -> None:
        task = delivery.task
        if task.get("coalesce_key") and task.get("coalesce_token"):
            _redis().eval(
                _COALESCE_ACK_SCRIPT, 2,
                worker_claimed_queue_key(delivery.queue),
                _coalesce_reservation(delivery.queue, task["task_type"], task["coalesce_key"]),
                delivery.lease, _coalesce_owner(task),
            )
        else:
            _redis().zrem(worker_claimed_queue_key(delivery.queue), delivery.lease)

    @staticmethod
    def set_result(task_id: str, result: dict, *, ttl: int = DEFAULT_TIMEOUT) -> None:
        """保存任务结果（供 API 查询）"""
        cache.set(
            worker_result_key(task_id),
            json.dumps(result, cls=DjangoJSONEncoder),
            timeout=ttl,
        )

    @staticmethod
    def reserve_result(
        task_id: str,
        result: dict,
        *,
        ttl: int = DEFAULT_TIMEOUT,
    ) -> bool:
        """原子创建结果占位；已有同 task_id 结果时返回 ``False``。"""
        return bool(cache.add(
            worker_result_key(task_id),
            json.dumps(result, cls=DjangoJSONEncoder),
            timeout=ttl,
        ))

    @staticmethod
    def scoped_result_ttl(result: dict) -> int | None:
        """读取可信作用域声明的结果 TTL，并限制在公共缓存契约范围内。

        返回 ``None`` 表示调用方应继续使用普通结果的默认 TTL。布尔值、
        非整数、没有延长意义的值和超出幂等窗口的值均不被接受，避免缓存
        内容被篡改后制造无限期结果键。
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
        """获取任务结果"""
        data = cache.get(worker_result_key(task_id))
        if data is None:
            return None
        return json.loads(data)

    @staticmethod
    def delete_result(task_id: str) -> None:
        """删除尚未对外生效的任务结果占位。"""
        cache.delete(worker_result_key(task_id))

    @staticmethod
    def queue_length(queue: str) -> int:
        """获取队列长度"""
        try:
            return _redis().llen(worker_queue_key(queue))
        except Exception:
            return 0


_handler_registry: dict[str, Callable] = {}
_terminal_failure_handler_registry: dict[str, Callable] = {}
_handler_owners: dict[str, str] = {}


def register_handler(task_type: str, handler: Callable, *, owner: str = ""):
    """注册任务处理器并返回 handler。

    插件 SDK 的 ``host_register_worker_handler`` 会调用这个显式函数；
    内置代码也可以继续使用下面的 ``@task_handler`` 装饰器。
    """
    task_name = str(task_type or '').strip()
    if not task_name:
        raise ValueError("task_type 不能为空")
    if not callable(handler):
        raise TypeError("handler 必须可调用")
    _handler_registry[task_name] = handler
    normalized_owner = str(owner or "").strip()
    if normalized_owner:
        _handler_owners[task_name] = normalized_owner
    else:
        _handler_owners.pop(task_name, None)
    return handler


def unregister_handler(task_type: str, *, expected_handler: Callable | None = None) -> bool:
    """注销任务处理器，返回是否确实移除了已有 handler。"""
    task_name = str(task_type or '').strip()
    if not task_name:
        return False
    current = _handler_registry.get(task_name)
    if current is None:
        return False
    if expected_handler is not None and current is not expected_handler:
        return False
    _handler_registry.pop(task_name, None)
    _terminal_failure_handler_registry.pop(task_name, None)
    _handler_owners.pop(task_name, None)
    return True


def register_terminal_failure_handler(
    task_type: str,
    handler: Callable,
    *,
    owner: str = "",
):
    """为已注册任务声明一个宿主管理的重试耗尽回调。"""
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
    """Remove every handler owned by one plugin runtime.

    Ownership is maintained in a host-side table rather than mutable callable
    attributes, so plugin code cannot claim or erase another plugin's entries.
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
        _terminal_failure_handler_registry.pop(task_name, None)
        _handler_owners.pop(task_name, None)
    return removed


def task_handler(task_type: str):
    """装饰器：注册任务处理器"""
    def decorator(func: Callable):
        return register_handler(task_type, func)
    return decorator


def get_handler(task_type: str) -> Callable | None:
    return _handler_registry.get(task_type)


def get_handler_owner(task_type: str) -> str:
    """返回 Worker handler 的宿主登记所有者。

    这是宿主内部的所有权事实，插件代码不能借此伪造或修改所有者；
    Worker 端口仅用它来区分同一插件的遗留运行时与跨插件抢占。
    """
    return _handler_owners.get(str(task_type or "").strip(), "")


def get_terminal_failure_handler(task_type: str) -> Callable | None:
    return _terminal_failure_handler_registry.get(task_type)


def get_all_handlers() -> dict[str, Callable]:
    return dict(_handler_registry)
