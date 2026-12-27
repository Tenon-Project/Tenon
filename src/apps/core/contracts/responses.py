"""统一 API 错误响应结构的冻结契约 DTO。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ErrorDetail:
    """单条错误明细（错误码、消息与可选字段名）。"""

    code: str
    message: str
    field: str = ""

