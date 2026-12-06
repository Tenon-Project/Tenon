from __future__ import annotations

from dataclasses import dataclass

from src.apps.core.contracts.auth import AuthPrincipal


@dataclass(frozen=True)
class RequestContext:
    request_id: str
    principal: AuthPrincipal
    ip: str = ""
    user_agent: str = ""
    locale: str = "zh-hans"
    trace_id: str = ""

