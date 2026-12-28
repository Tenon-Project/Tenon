"""服务主体（service principal）标识模型。"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ServicePrincipal:
    """不可变的服务主体，用于表示非人类调用方的身份。"""

    service_name: str
    username: str = ""

    @property
    def is_authenticated(self) -> bool:
        """服务主体始终视为已认证。"""
        return True

    @property
    def is_anonymous(self) -> bool:
        """服务主体始终不视为匿名。"""
        return False
