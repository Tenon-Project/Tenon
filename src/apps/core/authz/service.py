from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from src.apps.core.contracts.auth import AuthPrincipal, PermissionContextInput
from src.apps.core.contracts.context import RequestContext
from src.apps.core.contracts.modules import PermissionRequirement
from src.apps.permission_manager.engine.types import PermissionDecision


class AuthorizationDenied(PermissionError):
    def __init__(self, reason: str = "missing_permission", decision: PermissionDecision | None = None):
        super().__init__(reason)
        self.reason = reason
        self.decision = decision


@dataclass(frozen=True)
class AuthorizationDecision:
    allowed: bool
    reason: str = ""
    detail: PermissionDecision | None = None


class AuthorizationService:
    """统一鉴权门面（LP 权限解析引擎）。"""

    def check_principal(
        self,
        principal: AuthPrincipal,
        requirement: PermissionRequirement | str | Sequence[str] | None,
        *,
        mode: Literal["any", "all"] = "any",
        context: PermissionContextInput = None,
    ) -> AuthorizationDecision:
        if principal.is_disabled:
            return AuthorizationDecision(False, "principal_disabled")
        if requirement is None:
            return AuthorizationDecision(True)
        if isinstance(requirement, str):
            requirement = PermissionRequirement.all(requirement)
        elif not isinstance(requirement, PermissionRequirement):
            codes = tuple(str(c) for c in requirement if c)
            requirement = PermissionRequirement.all(*codes) if mode == "all" else PermissionRequirement.any(*codes)

        if requirement.mode == "public":
            return AuthorizationDecision(True)
        if requirement.mode == "internal":
            return AuthorizationDecision(False, "internal_only")
        if requirement.mode == "any":
            allowed = principal.has_any(*requirement.codes, context=context)
            return AuthorizationDecision(allowed, "" if allowed else "missing_any_permission")
        if requirement.mode == "all":
            if len(requirement.codes) == 1:
                decision = principal.resolve_permission(requirement.codes[0], context=context)
                return AuthorizationDecision(
                    decision.allowed,
                    "" if decision.allowed else decision.reason,
                    detail=decision,
                )
            allowed = principal.has_all(*requirement.codes, context=context)
            return AuthorizationDecision(allowed, "" if allowed else "missing_all_permissions")
        return AuthorizationDecision(False, "unknown_requirement")

    def check(
        self,
        context: RequestContext,
        requirement: PermissionRequirement | str | None,
        *,
        perm_context: PermissionContextInput = None,
    ) -> AuthorizationDecision:
        return self.check_principal(context.principal, requirement, context=perm_context)

    def require(
        self,
        context: RequestContext,
        requirement: PermissionRequirement | str | None,
        *,
        perm_context: PermissionContextInput = None,
    ) -> None:
        decision = self.check(context, requirement, perm_context=perm_context)
        if not decision.allowed:
            raise AuthorizationDenied(decision.reason, decision=decision.detail)

    def _principal_from_user(self, user) -> AuthPrincipal:
        """从 User / SimpleUser 对象构建携带 LP 快照的 AuthPrincipal。"""
        from src.apps.auth.service import get_permission_snapshot
        from src.apps.user_manager.models import User
        from src.util.jwtUtils import SimpleUser

        # 始终实时读取禁用状态，防止长连接/复用对象绕过禁用校验。
        identity = User.objects.filter(id=user.id).values("userName", "disable").first()
        fallback_username = user.username if isinstance(user, SimpleUser) else user.userName
        username = identity["userName"] if identity else fallback_username
        is_disabled = bool(identity["disable"]) if identity else True

        snapshot = get_permission_snapshot(user.id)
        return AuthPrincipal.from_user(
            user_id=user.id,
            username=username,
            permissions=(),
            is_superuser=snapshot.is_superuser,
            is_disabled=is_disabled,
            role_ids=snapshot.group_ids,
            max_weight=snapshot.max_weight,
            permission_snapshot=snapshot,
        )

    def resolve_user_permission(
        self,
        user,
        permission_code: str,
        *,
        context: PermissionContextInput = None,
    ) -> PermissionDecision:
        principal = self._principal_from_user(user)
        return principal.resolve_permission(permission_code, context=context)

    def check_user_permission(
        self,
        user,
        permission_code: str | Sequence[str] | PermissionRequirement | None,
        *,
        mode: Literal["any", "all"] = "any",
        context: PermissionContextInput = None,
    ) -> bool:
        if permission_code is None:
            return True
        principal = self._principal_from_user(user)
        return self.check_principal(principal, permission_code, mode=mode, context=context).allowed

    def require_user_permission(
        self,
        user,
        permission_code: str | Sequence[str] | PermissionRequirement | None,
        *,
        mode: Literal["any", "all"] = "any",
        context: PermissionContextInput = None,
    ) -> None:
        if permission_code is None:
            return
        principal = self._principal_from_user(user)
        decision = self.check_principal(principal, permission_code, mode=mode, context=context)
        if not decision.allowed:
            raise AuthorizationDenied(decision.reason or "missing_permission", decision=decision.detail)

    def is_superuser(self, user) -> bool:
        principal = self._principal_from_user(user)
        return not principal.is_disabled and principal.is_superuser

    @staticmethod
    def get_group_name(group_id: int | None) -> str | None:
        if not group_id:
            return None
        try:
            from src.apps.permission_manager.models import PermissionGroup

            return PermissionGroup.objects.get(id=group_id).name
        except Exception:
            return None

    @staticmethod
    def is_group_superuser(group_id: int | None) -> bool:
        """检查权限组是否是 super_admin 或包含全局 '*' 节点。"""
        if not group_id:
            return False
        try:
            from src.apps.permission_manager.engine.compiler import compile_group_snapshot

            snapshot = compile_group_snapshot(int(group_id))
            if snapshot.is_superuser:
                return True
            return any(r.node == "*" and r.value and not r.contexts for r in snapshot.rules)
        except Exception:
            return False


default_authorization_service = AuthorizationService()
