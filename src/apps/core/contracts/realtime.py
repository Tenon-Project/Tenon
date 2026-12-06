from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RealtimeGroupEvent:
    group_name: str
    event_type: str
    payload: object
    payload_key: str = "data"
