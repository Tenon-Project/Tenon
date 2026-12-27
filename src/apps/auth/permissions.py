from __future__ import annotations

from collections.abc import Callable, Iterable
from typing import Any, Literal

from rest_framework.permissions import BasePermission

from src.apps.core.authz.service import default_authorization_service
from src.apps.core.contracts.auth import PermissionContextInput


PERMISSION_CATEGORIES = ()
PERMISSIONS = ()


def _request_principal(request):
    """获取请求上附加的身份主体（如果存在）。

    Args:
        request: 传入的 HTTP/DRF 请求对象。

    Returns:
        请求关联的主体对象；若未设置则返回 ``None``。
    """
    try:
        return request.principal
    except AttributeError:
        return None


def _normalize_capabilities(capabilities: str | Iterable[str]) -> str | list[str]:
    """将单个权限码字符串或可迭代对象规范化为字符串或列表。

    Args:
        capabilities: 单个权限码或权限码可迭代对象。

    Returns:
        原始字符串，或权限码字符串列表。
    """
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
        """初始化权限检查器。

        Args:
            capability: 待检查的单个权限码或权限码可迭代对象。
            mode: 匹配策略，取 ``"any"`` 或 ``"all"``。
            context: 可选的回调，用于从请求与视图参数提取 LuckPerms 权限上下文。
        """
        super().__init__()
        self.capability = _normalize_capabilities(capability)
        self.mode = mode
        self.context_extractor = context

    def __call__(self):
        """返回自身，使实例可像 DRF 权限类一样传入。

        Returns:
            当前权限适配器实例。
        """
        return self

    def has_permission(self, request, view) -> bool:
        """检查请求主体是否满足权限规则。

        Args:
            request: 传入的 HTTP/DRF 请求对象。
            view: 处理该请求的 DRF 视图。

        Returns:
            若鉴权通过则返回 ``True``，否则返回 ``False``。
        """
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
        """初始化任一权限检查器。

        Args:
            *capabilities: 满足其一即可的权限码列表。
            context: 可选的权限上下文提取回调。
        """
        super().__init__(list(capabilities), mode="any", context=context)


class HasAllCapabilities(HasCapability):
    """DRF 权限适配器：校验当前用户同时拥有全部权限。"""

    def __init__(self, *capabilities: str, context: Callable[..., PermissionContextInput] | None = None):
        """初始化全部权限检查器。

        Args:
            *capabilities: 必须全部具备的权限码列表。
            context: 可选的权限上下文提取回调。
        """
        super().__init__(list(capabilities), mode="all", context=context)


class IsUserToken(BasePermission):
    """DRF 权限适配器：仅接受有效的最终用户身份，拒绝节点或匿名令牌。"""

    def has_permission(self, request, view) -> bool:
        """校验请求是否携带已启用的最终用户主体。

        Args:
            request: 传入的 HTTP/DRF 请求对象。
            view: 处理该请求的 DRF 视图。

        Returns:
            若主体为未禁用的非节点用户则返回 ``True``，否则返回 ``False``。
        """
        principal = _request_principal(request)
        return bool(principal and principal.user_id and not principal.is_node and not principal.is_disabled)


class IsNodeToken(BasePermission):
    """DRF 权限适配器：仅允许节点令牌。"""

    def has_permission(self, request, view) -> bool:
        """校验请求主体是否代表节点。

        Args:
            request: 传入的 HTTP/DRF 请求对象。
            view: 处理该请求的 DRF 视图。

        Returns:
            若主体为节点令牌则返回 ``True``，否则返回 ``False``。
        """
        principal = _request_principal(request)
        return bool(principal and principal.is_node)
