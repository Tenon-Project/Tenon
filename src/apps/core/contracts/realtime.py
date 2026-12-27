"""实时总线组事件的类型化契约定义。"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class RealtimeGroupEvent:
    """实时分组事件：目标组、事件类型与载荷（含载荷键名）。"""

    group_name: str
    event_type: str
    payload: object
    payload_key: str = "data"
