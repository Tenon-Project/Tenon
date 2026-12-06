from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class IdempotencyRecord:
    key: str
    status: Literal["reserved", "completed", "failed"]
    result: object | None = None


class IdempotencyService:
    def reserve(self, key: str) -> IdempotencyRecord:
        return IdempotencyRecord(key=key, status="reserved")

    def finish(self, key: str, result: object | None = None) -> IdempotencyRecord:
        return IdempotencyRecord(key=key, status="completed", result=result)

