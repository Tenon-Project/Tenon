"""HTTP API 权限校验装饰器（支持单码、any/all 组合、PermissionRequirement 与 LP 上下文提取器）。"""
from __future__ import annotations

from collections.abc import Sequence
from functools import wraps
from typing import Literal

from django.http import HttpRequest
from rest_framework.request import Request

from src.apps.core.authz.service import default_authorization_service
from src.apps.core.contracts.auth import AuthPrincipal
from src.apps.core.contracts.modules import PermissionRequirement
from src.apps.permission_manager.util.context_extractors import ContextExtractor
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.logger import Log
from src.util.messages import MSG_PERMISSION_DENIED, MSG_TOKEN_MISSING
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, i18n_text


class api_permission:
    """视图函数 / API 处理器权限校验装饰器。

    示例::

        @api_permission("node.file.write", context=node_context("node_uuid"))
        def write_file(req, node_uuid): ...

        @api_permission(["user.read", "user.manage"], mode="any")
        def list_users(req): ...
    """

    def __init__(
        self,
        permission: str | Sequence[str] | PermissionRequirement = "",
        *,
        mode: Literal["any", "all"] = "any",
        context: ContextExtractor | None = None,
    ):
        """初始化权限校验装饰器。

        Args:
            permission: 所需权限码、权限码序列或 PermissionRequirement 对象。
            mode: 多个权限码时的判定模式（``"any"`` 或 ``"all"``）。
            context: 可选的 LP 权限上下文提取器函数。
        """
        self._permission = permission
        self._mode = mode
        self._context_extractor = context

    def _resolve_context(self, req, args, kwargs):
        """调用上下文提取器，失败时记录告警并降级为空上下文。

        Args:
            req: 请求对象。
            args: 传给被包装视图的位置参数。
            kwargs: 传给被包装视图的关键字参数。

        Returns:
            提取出的权限上下文映射/列表，不可用时返回 None。
        """
        if self._context_extractor is None:
            return None
        try:
            return self._context_extractor(req, *args, **kwargs)
        except Exception as exc:
            Log.warning(f"[api_permission] 上下文提取失败，已按空上下文降级: {exc}")
            return None

    def __call__(self, func):
        """使用权限校验逻辑包装目标视图函数。

        Args:
            func: 待保护的视图函数或 API 处理器。

        Returns:
            执行 ``func`` 前先校验权限的装饰后函数。
        """
        @wraps(func)
        def wrapper(*args, **kwargs):
            """在执行被包装处理器前强制校验所配置的权限。

            Args:
                *args: 转发给被包装处理器的位置参数。
                **kwargs: 转发给被包装处理器的关键字参数。

            Returns:
                鉴权通过时返回处理器响应，否则返回 403 失败响应。

            Raises:
                RuntimeError: 参数中未包含 HTTP 或 DRF 请求对象时抛出。
            """
            req = None
            for arg in args:
                if isinstance(arg, (Request, HttpRequest)):
                    req = arg
                    break
            if req is None:
                raise RuntimeError("request does not exist")

            perm_ctx = self._resolve_context(req, args, kwargs)
            principal = getattr(req, "principal", None)
            if isinstance(principal, AuthPrincipal):
                decision = default_authorization_service.check_principal(
                    principal,
                    self._permission,
                    mode=self._mode,
                    context=perm_ctx,
                )
                if decision.allowed:
                    return func(*args, **kwargs)
                Log.debug(
                    f"[api_permission] 拒绝访问: user={principal.username}(uid={principal.user_id}) "
                    f"required={self._permission} mode={self._mode} ctx={perm_ctx} reason={decision.reason}"
                )
                return api_fail(
                    message=i18n_text(MSG_PERMISSION_DENIED, fallback="权限不足"),
                    code="PERMISSION_DENIED",
                    http_status=403,
                )

            uid = get_user_id_from_request(req)
            user = get_user_by_id(uid)
            if not user:
                return api_fail(
                    message=i18n_text(MSG_TOKEN_MISSING, fallback="账户未登录"),
                    code="TOKEN_MISSING",
                    http_status=403,
                )

            if default_authorization_service.check_user_permission(
                user,
                self._permission,
                mode=self._mode,
                context=perm_ctx,
            ):
                return func(*args, **kwargs)

            Log.debug(
                f"[api_permission] 拒绝访问: user={user.userName}(uid={user.id}) "
                f"required={self._permission} mode={self._mode} ctx={perm_ctx}"
            )
            return api_fail(
                message=i18n_text(MSG_PERMISSION_DENIED, fallback="权限不足"),
                code="PERMISSION_DENIED",
                http_status=403,
            )

        return wrapper
