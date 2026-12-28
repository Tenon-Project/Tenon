"""认证中间件写入请求对象的类型化调用方信息。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass
class RequestPayload:
    """认证中间件解析出的类型化请求属性。"""
    user_id: int | None = None
    username: str = ""
    is_node: bool = False
    node_uuid: str | None = None
