"""WebSocket 消息信封的数据契约定义。"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class WebSocketEnvelope:
    """WebSocket 单条消息的标准化信封（action + payload + 请求关联 ID）。"""

    action: str
    payload: object
    request_id: str = ""

