"""AuditPort — 审计日志接口"""
from __future__ import annotations

from typing import Protocol


class AuditPort(Protocol):
    """审计日志接口"""

    def log(self, event_type: str, message: str, data: dict = None) -> None:
        """写入审计日志"""
        ...

    def write(self, user_id: int, action: str, module: str = '', content: str = '') -> object:
        """按已注册审计动作写入用户操作审计。"""
        ...
