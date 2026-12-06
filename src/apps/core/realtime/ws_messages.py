from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class WebSocketEnvelope:
    action: str
    payload: object
    request_id: str = ""

