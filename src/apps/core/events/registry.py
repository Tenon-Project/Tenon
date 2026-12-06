from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EventSubscriberSpec:
    event_type: str
    dotted_path: str
    owner: str

