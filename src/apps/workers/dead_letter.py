"""Dead-letter queue — 失败任务持久化存储，支持状态追踪。"""
from __future__ import annotations

import json

from django.core.cache import cache
from django.utils import timezone
from src.util.logger import Log
from src.util.redis_client import get_redis_client
from src.apps.workers.keys import (
    worker_dlq_fallback_key,
    worker_dlq_index_key,
    worker_dlq_key,
)

DLQ_TTL = 86400 * 7  # 7 天保留


def _redis():
    """返回底层 Redis 客户端，兼容 Django 4.2 原生 RedisCache 与旧版 django-redis。

    旧实现直接调用 ``cache.client.get_client()``，但 Django 4.2 原生
    ``RedisCache`` 没有 ``client`` 属性（底层走 ``cache._cache.get_client()``），
    导致 ``'RedisCache' object has no attribute 'client'`` 异常被 catch 后回退到
    fallback 索引——索引与实际任务记录因此不一致。
    """
    return get_redis_client(write=True)


def _fallback_index() -> list[tuple[float, str]]:
    index = cache.get(worker_dlq_fallback_key()) or []
    return [(float(score), str(task_id)) for score, task_id in index]


def _set_fallback_index(index: list[tuple[float, str]]) -> None:
    cache.set(worker_dlq_fallback_key(), index, timeout=DLQ_TTL)


class DeadLetterQueue:
    """基于 Redis 的死信队列，记录失败任务。"""

    @staticmethod
    def push(
        task_id: str,
        queue: str,
        task_type: str,
        payload: dict,
        error: str,
        *,
        attempts: int = 0,
    ) -> None:
        """将失败任务写入死信队列。"""
        record = json.dumps({
            "task_id": task_id,
            "queue": queue,
            "task_type": task_type,
            "payload": payload,
            "error": error,
            "attempts": attempts,
            "status": "failed",
            "failed_at": timezone.now().isoformat(),
        })
        key = worker_dlq_key(task_id)
        cache.set(key, record, timeout=DLQ_TTL)
        score = timezone.now().timestamp()
        try:
            redis_client = _redis()
            index_key = worker_dlq_index_key()
            redis_client.zadd(index_key, {task_id: score})
            redis_client.expire(index_key, DLQ_TTL)
        except Exception:
            index = [(s, tid) for s, tid in _fallback_index() if tid != task_id]
            index.append((score, task_id))
            _set_fallback_index(index)
        Log.warning(f"DLQ: task {task_id} ({task_type}) moved to dead letter after {attempts} attempts: {error}")

    @staticmethod
    def get(task_id: str) -> dict | None:
        """获取单条死信记录。"""
        data = cache.get(worker_dlq_key(task_id))
        if data is None:
            return None
        return json.loads(data) if isinstance(data, str) else data

    @staticmethod
    def list_recent(limit: int = 50) -> list[dict]:
        """列出最近的死信记录。"""
        return DeadLetterQueue.list_page(page=1, page_size=limit)

    @staticmethod
    def list_page(page: int = 1, page_size: int = 50) -> list[dict]:
        """按最近失败时间分页列出死信记录。"""
        start = max(page - 1, 0) * page_size
        end = start + page_size - 1
        try:
            ids = _redis().zrevrange(worker_dlq_index_key(), start, end)
        except Exception:
            ids = [
                task_id
                for _score, task_id in sorted(_fallback_index(), key=lambda item: item[0], reverse=True)[start : end + 1]
            ]
        results = []
        for task_id in ids:
            if isinstance(task_id, bytes):
                task_id = task_id.decode()
            record = DeadLetterQueue.get(task_id)
            if record:
                results.append(record)
        return results

    @staticmethod
    def retry(task_id: str) -> dict | None:
        """把死信任务以新任务 ID 重新入队，并保留原记录等待成功确认。"""
        record = DeadLetterQueue.get(task_id)
        if record is None:
            return None
        if record.get("status") == "requeued" and record.get("replayed_task_id"):
            return record
        from src.apps.workers.task_queue import TaskQueue

        replayed_task_id = TaskQueue.enqueue(
            queue=str(record.get("queue") or "default"),
            task_type=str(record.get("task_type") or ""),
            payload=record.get("payload") if isinstance(record.get("payload"), dict) else {},
            idempotency_key=f"dlq-replay:{task_id}",
            source_dlq_task_id=task_id,
        )
        record["status"] = "requeued"
        record["replayed_task_id"] = replayed_task_id
        record["requeued_at"] = timezone.now().isoformat()
        cache.set(worker_dlq_key(task_id), json.dumps(record), timeout=DLQ_TTL)
        return record

    @staticmethod
    def ack(task_id: str) -> bool:
        """确认任务已处理，从死信索引移除。"""
        try:
            _redis().zrem(worker_dlq_index_key(), task_id)
        except Exception:
            index = [(score, tid) for score, tid in _fallback_index() if tid != task_id]
            _set_fallback_index(index)
        return cache.delete(worker_dlq_key(task_id)) > 0

    @staticmethod
    def count() -> int:
        """返回死信队列中的任务数。"""
        try:
            return int(_redis().zcard(worker_dlq_index_key()))
        except Exception:
            return sum(1 for _score, task_id in _fallback_index() if DeadLetterQueue.get(task_id))
