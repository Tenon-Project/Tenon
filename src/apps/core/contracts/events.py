from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from src.apps.core.contracts.auth import AuthPrincipal


@dataclass(frozen=True)
class DomainEvent:
    event_id: str
    event_type: str
    occurred_at: datetime
    actor: AuthPrincipal | None
    payload: object
    aggregate_type: str = ""
    aggregate_id: str = ""
    idempotency_key: str = ""

