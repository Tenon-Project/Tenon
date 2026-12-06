"""TaskQueue — 基于 Redis list 的简单任务队列。

使用 LPUSH 入队、BRPOP 出队，支持多队列和重试。
"""
from __future__ import annotations

import json
import time
import uuid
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
from src.apps.workers.keys import worker_delayed_queue_key, worker_queue_key, worker_result_key

DEFAULT_TIMEOUT = CACHE_TTL_WORKER_RESULT  # 普通结果保留 5 分钟
SCOPED_RESULT_TTL_FIELD = "result_ttl_seconds"
MAX_DELAY_SECONDS = 24 * 60 * 60
MAX_RUNTIME_WAIT_ATTEMPTS = 6
MAX_RETRYABLE_ERROR_ATTEMPTS = 60


class WorkerQueueUnavailable(RuntimeError):
    """Worker 队列后端当前不可用。"""


_PROMOTE_DUE_SCRIPT = """
local items = redis.call('ZRANGEBYSCORE', KEYS[1], '-inf', ARGV[1], 'LIMIT', 0, 100)
for _, item in ipairs(items) do
    if redis.call('ZREM', KEYS[1], item) == 1 then
        redis.call('LPUSH', KEYS[2], item)
    end
end
return #items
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
    ) -> str:
        """入队一个任务，返回 task_id"""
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
        task_id = str(task_id or uuid.uuid4())
        try:
            uuid.UUID(task_id)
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
        encoded = json.dumps(serialized)
        try:
            redis_client = _redis()
            if delay_seconds:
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
            return json.loads(data)
        except RedisTimeoutError:
            return None
        except Exception as exc:
            raise WorkerQueueUnavailable(
                f"worker queue {queue} unavailable ({type(exc).__name__})"
            ) from exc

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
