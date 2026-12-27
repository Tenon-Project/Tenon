"""事件订阅契约：事件类型、处理器点分路径与归属模块的声明式规格。"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class EventSubscriberSpec:
    """事件订阅规格：事件类型、处理器点分路径与归属模块。"""

    event_type: str
    dotted_path: str
    owner: str

