from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class AccessPolicy:
    resource_type: str
    action: str
    permission_code: str
    hide_on_denied: bool = False

