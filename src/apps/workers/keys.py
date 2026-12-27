"""Worker Redis 键构造器，隔离本地开发与共享部署运行时。"""

from __future__ import annotations

import hashlib
import os
import re

from django.conf import settings

from src.util.cache_keys import (
    CACHE_PREFIX_WORKER_DLQ,
    CACHE_PREFIX_WORKER_IDEMPOTENCY,
    CACHE_PREFIX_WORKER_QUEUE,
    CACHE_PREFIX_WORKER_RESULT,
)


_NAMESPACE_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")


def worker_queue_namespace() -> str:
    """返回当前运行时的 Worker 队列命名空间。

    Returns:
        配置的命名空间、DEBUG 下 SQLite 的本地摘要，或 ``"default"``。

    Raises:
        ValueError: ``TENON_WORKER_QUEUE_NAMESPACE`` 含非法字符时抛出。
    """
    configured = os.getenv("TENON_WORKER_QUEUE_NAMESPACE", "").strip()
    if configured:
        if _NAMESPACE_PATTERN.fullmatch(configured) is None:
            raise ValueError("Worker 队列命名空间只能包含字母、数字、点、横线和下划线")
        return configured

    database = dict(settings.DATABASES.get("default", {}) or {})
    engine = str(database.get("ENGINE") or "")
    if bool(settings.DEBUG) and engine.endswith("sqlite3"):
        identity = "|".join((
            str(settings.BASE_DIR),
            str(database.get("NAME") or ""),
        ))
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()[:12]
        return f"local-{digest}"
    return "default"


def worker_queue_key(queue: str) -> str:
    """构造指定队列的 Redis list 键。

    Args:
        queue: 队列名称。

    Returns:
        带命名空间的就绪队列 list 键。
    """
    return _worker_key("queue", _required_value(queue, "queue"))


def worker_delayed_queue_key(queue: str) -> str:
    """构造指定队列延迟任务的 Redis 有序集合键。

    Args:
        queue: 队列名称。

    Returns:
        带命名空间的延迟任务有序集合键。
    """
    return f"{worker_queue_key(queue)}:delayed"


def worker_claimed_queue_key(queue: str) -> str:
    """构造已认领在途投递任务的 Redis 有序集合键。

    Args:
        queue: 队列名称。

    Returns:
        带命名空间的认领租约有序集合键。
    """
    return f"{worker_queue_key(queue)}:claimed"


def worker_result_key(task_id: str) -> str:
    """构造 Worker 任务结果缓存键。

    Args:
        task_id: 任务 ID。

    Returns:
        带命名空间的任务结果缓存键。
    """
    return _worker_key("result", _required_value(task_id, "task_id"))


def worker_idempotency_key(idempotency_key: str) -> str:
    """构造 Worker 幂等锁缓存键。

    Args:
        idempotency_key: 调用方提供的幂等键。

    Returns:
        带命名空间的幂等锁缓存键。
    """
    value = _required_value(idempotency_key, "idempotency_key")
    namespace = worker_queue_namespace()
    if namespace == "default":
        return f"{CACHE_PREFIX_WORKER_IDEMPOTENCY}{value}"
    return f"sm:worker:{namespace}:idempotency:{value}"


def worker_dlq_key(task_id: str) -> str:
    """构造单条死信任务记录缓存键。

    Args:
        task_id: 任务 ID。

    Returns:
        带命名空间的死信条目缓存键。
    """
    return _worker_key("dlq", _required_value(task_id, "task_id"))


def worker_dlq_index_key() -> str:
    """构造死信队列索引的 Redis 有序集合键。

    Returns:
        带命名空间的死信索引 Redis 键。
    """
    return _worker_key("dlq", "index")


def worker_dlq_fallback_key() -> str:
    """构造死信索引降级缓存键。

    Returns:
        带命名空间的死信降级索引缓存键。
    """
    return _worker_key("dlq", "index:fallback")


def _worker_key(kind: str, suffix: str) -> str:
    """按运行时命名空间构造 Worker Redis 键。

    Args:
        kind: 键类别（``"queue"``、``"result"`` 或 ``"dlq"``）。
        suffix: 已校验的键后缀。

    Returns:
        完整的 Redis 或缓存键字符串。
    """
    namespace = worker_queue_namespace()
    if namespace == "default":
        prefixes = {
            "queue": CACHE_PREFIX_WORKER_QUEUE,
            "result": CACHE_PREFIX_WORKER_RESULT,
            "dlq": CACHE_PREFIX_WORKER_DLQ,
        }
        return f"{prefixes[kind]}{suffix}"
    return f"sm:worker:{namespace}:{kind}:{suffix}"


def _required_value(value: str, field_name: str) -> str:
    """规范化并校验必填键片段。

    Args:
        value: 原始键片段值。
        field_name: 用于报错的字段名称。

    Returns:
        去除首尾空白后的非空字符串。

    Raises:
        ValueError: 规范化结果为空时抛出。
    """
    normalized = str(value or "").strip()
    if not normalized:
        raise ValueError(f"{field_name} 不能为空")
    return normalized
