from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class RequestPayload:
    """Typed request attributes set by AuthMiddleware."""
    user_id: int | None = None
    username: str = ""
    is_node: bool = False
    node_uuid: str | None = None
