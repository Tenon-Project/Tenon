"""principal_factory — 从 Django User 对象或 JWT payload 构建携带 LP 快照的 AuthPrincipal。"""
from __future__ import annotations

from src.apps.auth.service import get_permission_snapshot, get_permissions
from src.apps.core.contracts.auth import AuthPrincipal


def principal_from_user(user) -> AuthPrincipal:
    """从 ``user_manager.User`` 对象构建 AuthPrincipal（带 LP 编译快照）。"""
    if user is None:
        return AuthPrincipal.anonymous()
    snapshot = get_permission_snapshot(user.id)
    perms = get_permissions(user.id)
    return AuthPrincipal.from_user(
        user_id=user.id,
        username=str(user.userName or ""),
        permissions=perms,
        is_superuser=snapshot.is_superuser,
        is_disabled=user.disable,
        role_ids=snapshot.group_ids,
        max_weight=snapshot.max_weight,
        permission_snapshot=snapshot,
    )


def principal_from_jwt_payload(payload: dict) -> AuthPrincipal:
    """从 JWT payload dict 构建 AuthPrincipal。"""
    if payload is None:
        return AuthPrincipal.anonymous()
    if payload.get("is_node"):
        return AuthPrincipal.from_node(node_uuid=payload.get("node_uuid", ""))
    user_id = payload.get("user_id")
    if not user_id:
        return AuthPrincipal.anonymous()
    snapshot = get_permission_snapshot(user_id)
    perms = get_permissions(user_id)
    return AuthPrincipal.from_user(
        user_id=user_id,
        username=payload.get("username", ""),
        permissions=perms,
        is_superuser=snapshot.is_superuser,
        role_ids=snapshot.group_ids,
        max_weight=snapshot.max_weight,
        permission_snapshot=snapshot,
    )
