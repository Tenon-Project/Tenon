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
        self._permission = permission
        self._mode = mode
        self._context_extractor = context

    def _resolve_context(self, req, args, kwargs):
        if self._context_extractor is None:
            return None
        try:
            return self._context_extractor(req, *args, **kwargs)
        except Exception as exc:
            Log.warning(f"[api_permission] 上下文提取失败，已按空上下文降级: {exc}")
            return None

    def __call__(self, func):
        @wraps(func)
        def wrapper(*args, **kwargs):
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
