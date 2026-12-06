from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from src.apps.permission_manager.engine.types import PermissionDecision, UserPermissionSnapshot

PrincipalType = Literal["user", "node", "download_ticket", "anonymous"]
PermissionContextInput = Mapping[str, str] | Sequence[Mapping[str, str]] | None


@dataclass(frozen=True)
class AuthPrincipal:
    """Unified identity contract for HTTP, WebSocket, workers, and plugins."""

    principal_type: PrincipalType
    user_id: int | None = None
    username: str = ""
    node_uuid: str | None = None
    role_ids: tuple[int, ...] = ()
    permission_codes: tuple[str, ...] = ()
    is_superuser: bool = False
    is_disabled: bool = False
    max_weight: int = 0
    permission_snapshot: "UserPermissionSnapshot | None" = None

    @property
    def is_node(self) -> bool:
        return self.principal_type == "node"

    @property
    def is_anonymous(self) -> bool:
        return self.principal_type == "anonymous"

    @property
    def permissions(self) -> tuple[str, ...]:
        return self.permission_codes

    @property
    def group_ids(self) -> tuple[int, ...]:
        return self.role_ids

    def resolve_permission(self, code: str, context: PermissionContextInput = None) -> "PermissionDecision":
        from src.apps.permission_manager.engine.matcher import match_node_specificity
        from src.apps.permission_manager.engine.resolver import resolve_permission_in_contexts
        from src.apps.permission_manager.engine.types import PermissionDecision

        if self.is_disabled:
            return PermissionDecision(allowed=False, code=code, value=False, reason="disabled")
        if self.is_superuser:
            return PermissionDecision(allowed=True, code=code, value=True, reason="super_admin")
        if self.permission_snapshot is not None:
            return resolve_permission_in_contexts(self.permission_snapshot, code, context)
        # 轻量测试/纯内存主体回退：支持精确码、* 与通配符匹配
        for pattern in self.permission_codes:
            if pattern == "*" or match_node_specificity(pattern, code) is not None:
                return PermissionDecision(allowed=True, code=code, value=True, reason="group")
        return PermissionDecision(allowed=False, code=code, value=None, reason="default_deny")

    def has_permission(self, code: str, context: PermissionContextInput = None) -> bool:
        if self.is_disabled:
            return False
        if self.is_superuser:
            return True
        if self.permission_snapshot is not None:
            return self.resolve_permission(code, context=context).allowed
        from src.apps.permission_manager.engine.matcher import match_node_specificity

        return any(
            pattern == "*" or match_node_specificity(pattern, code) is not None
            for pattern in self.permission_codes
        )

    def has_any(self, *codes: str, context: PermissionContextInput = None) -> bool:
        if self.is_disabled:
            return False
        if self.is_superuser:
            return True
        return any(self.has_permission(code, context=context) for code in codes)

    def has_all(self, *codes: str, context: PermissionContextInput = None) -> bool:
        if self.is_disabled:
            return False
        if self.is_superuser:
            return True
        return all(self.has_permission(code, context=context) for code in codes)

    @classmethod
    def anonymous(cls) -> AuthPrincipal:
        return cls(principal_type="anonymous")

    @classmethod
    def from_user(
        cls,
        user_id: int,
        username: str,
        permissions: tuple[str, ...] = (),
        is_superuser: bool = False,
        role_ids: tuple[int, ...] = (),
        is_disabled: bool = False,
        max_weight: int = 0,
        permission_snapshot: "UserPermissionSnapshot | None" = None,
    ) -> AuthPrincipal:
        return cls(
            principal_type="user",
            user_id=user_id,
            username=username,
            role_ids=role_ids,
            permission_codes=permissions,
            is_superuser=is_superuser,
            is_disabled=is_disabled,
            max_weight=max_weight,
            permission_snapshot=permission_snapshot,
        )

    @classmethod
    def from_node(cls, node_uuid: str) -> AuthPrincipal:
        return cls(principal_type="node", node_uuid=node_uuid)

    @classmethod
    def from_download_ticket(cls, user_id: int, username: str) -> AuthPrincipal:
        return cls(principal_type="download_ticket", user_id=user_id, username=username)
