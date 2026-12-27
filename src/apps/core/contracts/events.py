"""跨模块域事件契约：统一的不可变事件载荷结构。"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from src.apps.core.contracts.auth import AuthPrincipal


@dataclass(frozen=True)
class DomainEvent:
    """域事件载荷：标识、类型、时间、发起者与业务负载。"""

    event_id: str
    event_type: str
    occurred_at: datetime
    actor: AuthPrincipal | None
    payload: object
    aggregate_type: str = ""
    aggregate_id: str = ""
    idempotency_key: str = ""

