"""请求上下文契约：贯穿鉴权与业务链路的请求级信息载体。"""

from __future__ import annotations

from dataclasses import dataclass

from src.apps.core.contracts.auth import AuthPrincipal


@dataclass(frozen=True)
class RequestContext:
    """单次请求的不可变上下文：请求标识、主体与来源信息。"""

    request_id: str
    principal: AuthPrincipal
    ip: str = ""
    user_agent: str = ""
    locale: str = "zh-hans"
    trace_id: str = ""

