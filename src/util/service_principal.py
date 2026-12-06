from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ServicePrincipal:
    service_name: str
    username: str = ""

    @property
    def is_authenticated(self) -> bool:
        return True

    @property
    def is_anonymous(self) -> bool:
        return False
