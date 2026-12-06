"""api_key 测试共享构造助手（普通函数；fixtures 见 conftest.py）。"""
from __future__ import annotations

import uuid
from datetime import timedelta

from django.utils import timezone

from src.apps.core.api_key.models import _RiskMax, ApiKey
from src.apps.core.api_key.services import keys as key_service
from src.apps.auth.service import invalidate
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User


def make_user(key_suffix: str, *, disable: bool = False) -> User:
    """新建一个独立命名的用户（password/salt 唯一，避免 uk 冲突）。"""
    return User.objects.create(
        userName=f"apikey_{key_suffix}_{uuid.uuid4().hex[:6]}",
        password="x",
        passwordSalt=f"salt-{key_suffix}-{uuid.uuid4().hex[:6]}",
        disable=disable,
    )


def make_key(
    *,
    subject: User,
    creator: User,
    risk_max: str = _RiskMax.WRITE,
    rate_limit: int = 60,
    rate_window: int = 60,
    max_concurrent: int = 4,
    expires_in_days: int | None = None,
    active: bool = True,
    name: str | None = None,
) -> tuple[ApiKey, str]:
    """经 keys.create_key 落一条凭据，返回 (key, 明文)。"""
    expires_at = (
        timezone.now() + timedelta(days=expires_in_days)
        if expires_in_days is not None
        else None
    )
    key, plain = key_service.create_key(
        creator_user=creator,
        subject_user=subject,
        name=name or f"key-{uuid.uuid4().hex[:6]}",
        risk_max=risk_max,
        rate_limit=rate_limit,
        rate_window_seconds=rate_window,
        max_concurrent=max_concurrent,
        expires_at=expires_at,
    )
    key.is_active = active
    key.save(update_fields=["is_active", "updated_at"])
    return key, plain


def grant_permissions(user: User, *codes: str) -> PermissionGroup:
    """给用户建一个独立权限组并授予指定权限码（测试专用最小路径）。"""
    group, _ = PermissionGroup.objects.get_or_create(
        key=f"apikey_test_{uuid.uuid4().hex[:8]}",
        defaults={"name": f"api_key 测试组 {uuid.uuid4().hex[:8]}", "weight": 200},
    )
    for code in codes:
        PermissionCode.objects.get_or_create(
            code=code, defaults={"module_id": "test", "active": True}
        )
        GroupPermissionNode.objects.get_or_create(
            group=group,
            node=code,
            context_hash="global",
            defaults={"value": True, "contexts": {}},
        )
    UserGroupMembership.objects.get_or_create(
        user=user, group=group, context_hash="global", defaults={"contexts": {}}
    )
    return group


def assign_user_role(user: User, group: PermissionGroup) -> None:
    """把用户纳入指定权限组。"""
    UserGroupMembership.objects.get_or_create(
        user=user, group=group, context_hash="global", defaults={"contexts": {}}
    )


def assign_user_permission(user: User, code: str) -> None:
    """给用户挂一个独立权限组并授予指定权限码（测试专用最小路径）。"""
    grant_permissions(user, code)
    invalidate(user.pk)
