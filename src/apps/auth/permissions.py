from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any, Literal

from rest_framework.permissions import BasePermission

from src.apps.core.authz.service import default_authorization_service
from src.apps.core.contracts.auth import PermissionContextInput


PERMISSION_CATEGORIES = ()
PERMISSIONS = ()


def _request_principal(request):
    try:
        return request.principal
    except AttributeError:
        return None


def _normalize_capabilities(capabilities: str | Iterable[str]) -> str | list[str]:
    if isinstance(capabilities, str):
        return capabilities
    return [code for code in capabilities]


class HasCapability(BasePermission):
    """DRF 权限适配器：校验当前用户拥有指定权限（支持 LP 上下文提取器）。"""

    capability: str | list[str]
    mode: Literal["any", "all"]
    context_extractor: Callable[..., PermissionContextInput] | None

    def __init__(
        self,
        capability: str | Iterable[str] = "",
        *,
        mode: Literal["any", "all"] = "any",
        context: Callable[..., PermissionContextInput] | None = None,
    ):
        super().__init__()
        self.capability = _normalize_capabilities(capability)
        self.mode = mode
        self.context_extractor = context

    def __call__(self):
        return self

    def has_permission(self, request, view) -> bool:
        principal = _request_principal(request)
        if principal is None:
            return False
        if not self.capability:
            return True
        perm_ctx = None
        if self.context_extractor is not None:
            kwargs = getattr(view, "kwargs", {}) or {}
            perm_ctx = self.context_extractor(request, **kwargs)
        return default_authorization_service.check_principal(
            principal,
            self.capability,
            mode=self.mode,
            context=perm_ctx,
        ).allowed


class HasAnyCapability(HasCapability):
    """DRF 权限适配器：校验当前用户拥有任一权限。"""

    def __init__(self, *capabilities: str, context: Callable[..., PermissionContextInput] | None = None):
        super().__init__(list(capabilities), mode="any", context=context)


class HasAllCapabilities(HasCapability):
    """DRF 权限适配器：校验当前用户同时拥有全部权限。"""

    def __init__(self, *capabilities: str, context: Callable[..., PermissionContextInput] | None = None):
        super().__init__(list(capabilities), mode="all", context=context)


class IsUserToken(BasePermission):
    """只接受有效的最终用户身份，不接受节点或匿名令牌。"""

    def has_permission(self, request, view) -> bool:
        principal = _request_principal(request)
        return bool(principal and principal.user_id and not principal.is_node and not principal.is_disabled)


class IsNodeToken(BasePermission):
    """DRF 权限适配器：仅允许节点 Token。"""

    def has_permission(self, request, view) -> bool:
        principal = _request_principal(request)
        return bool(principal and principal.is_node)
