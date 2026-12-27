"""RequestContext 构建辅助。"""
from __future__ import annotations

import uuid

from src.apps.core.contracts.context import RequestContext
from src.apps.core.contracts.auth import AuthPrincipal


def build_request_context(request, principal: AuthPrincipal | None = None) -> RequestContext:
    """从 Django HttpRequest 构建 RequestContext"""
    if principal is None:
        principal = AuthPrincipal.anonymous()
    return RequestContext(
        request_id=str(uuid.uuid4()),
        principal=principal,
        ip=_get_client_ip(request),
        user_agent=request.META.get("HTTP_USER_AGENT", ""),
        locale=request.META.get("HTTP_ACCEPT_LANGUAGE", ""),
    )


def _get_client_ip(request) -> str:
    """提取客户端 IP：优先取 X-Forwarded-For 首段，否则回退 REMOTE_ADDR。"""
    x_forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded:
        return x_forwarded.split(",")[0].strip()
    return request.META.get("REMOTE_ADDR", "")
