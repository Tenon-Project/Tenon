"""统一认证主体契约：HTTP、WebSocket、worker 与插件路径的已认证身份表示。"""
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
    """HTTP、WebSocket、worker 与插件的统一身份契约。"""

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
        """主体是否为节点。"""
        return self.principal_type == "node"

    @property
    def is_anonymous(self) -> bool:
        """主体是否为匿名用户。"""
        return self.principal_type == "anonymous"

    @property
    def permissions(self) -> tuple[str, ...]:
        """主体持有的权限码列表。"""
        return self.permission_codes

    @property
    def group_ids(self) -> tuple[int, ...]:
        """主体持有的角色（权限组）ID 列表。"""
        return self.role_ids

    def resolve_permission(self, code: str, context: PermissionContextInput = None) -> "PermissionDecision":
        """解析指定权限码在给定上下文下是否允许。

        Args:
            code: 权限码。
            context: 权限上下文（上下文映射或其序列）。

        Returns:
            权限判定对象；禁用主体直接拒绝、超管直接放行，有权限快照时按
            快照解析，否则对 permission_codes 做精确/通配符匹配。
        """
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
        """判断主体是否拥有指定权限码。

        Args:
            code: 权限码。
            context: 权限上下文。

        Returns:
            是否允许；禁用主体恒为 False，超管恒为 True。
        """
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
        """判断主体是否拥有给定权限码中的任意一个。

        Args:
            *codes: 权限码。
            context: 权限上下文。

        Returns:
            是否至少命中一个。
        """
        if self.is_disabled:
            return False
        if self.is_superuser:
            return True
        return any(self.has_permission(code, context=context) for code in codes)

    def has_all(self, *codes: str, context: PermissionContextInput = None) -> bool:
        """判断主体是否拥有给定的全部权限码。

        Args:
            *codes: 权限码。
            context: 权限上下文。

        Returns:
            是否全部命中。
        """
        if self.is_disabled:
            return False
        if self.is_superuser:
            return True
        return all(self.has_permission(code, context=context) for code in codes)

    @classmethod
    def anonymous(cls) -> AuthPrincipal:
        """构造匿名用户主体。"""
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
        """构造用户类型主体。

        Args:
            user_id: 用户 ID。
            username: 用户名。
            permissions: 权限码元组。
            is_superuser: 是否超级管理员。
            role_ids: 角色 ID 元组。
            is_disabled: 是否被禁用。
            max_weight: 最大权限组权重。
            permission_snapshot: 权限快照，None 时回退 permission_codes 模式匹配。

        Returns:
            AuthPrincipal 实例。
        """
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
        """构造节点类型主体（以 node_uuid 标识）。"""
        return cls(principal_type="node", node_uuid=node_uuid)

    @classmethod
    def from_download_ticket(cls, user_id: int, username: str) -> AuthPrincipal:
        """构造下载票据类型主体。"""
        return cls(principal_type="download_ticket", user_id=user_id, username=username)
