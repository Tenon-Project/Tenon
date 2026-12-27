from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TaskEnvelope:
    """封装入队 Worker 任务及其元数据的不可变信封对象。"""

    task_id: str
    queue: str
    task_type: str
    payload: object
    idempotency_key: str
    schema_version: int = 1

