"""节点命令派发结果与通道消息的冻结契约 DTO。"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal


@dataclass(frozen=True)
class NodeCommandResult:
    """单次节点命令派发的结构化结果。"""

    request_id: str
    status: Literal["queued", "sent", "failed", "timeout"]
    message: str = ""


@dataclass(frozen=True)
class NodeChannelMessage:
    """经节点通道下行/上行的消息载荷契约。"""

    node_uuid: str
    event_type: str
    payload: object
    payload_key: Literal["payload", "data", "usage_data", "inline"] = "payload"
    action: str = ""
    sender_channel: str | None = None
    request_id: str = ""
    response_cache_key: str | None = None
    request_user_id: int | None = None
    extra: tuple[tuple[str, object], ...] = field(default_factory=tuple)
