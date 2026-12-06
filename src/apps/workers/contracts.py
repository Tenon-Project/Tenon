from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class TaskEnvelope:
    task_id: str
    queue: str
    task_type: str
    payload: object
    idempotency_key: str
    schema_version: int = 1

