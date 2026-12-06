"""Guard 审批人权限解析测试。"""
from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.core.guard.services.identity import users_with_permission
from src.apps.core.guard.contracts import ScopeRef
from src.apps.core.guard.scopes import group_reviewers
from src.apps.group.manager.models import GroupAccessPolicy, Node_Group
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


def _user(name: str) -> User:
    """创建启用用户。"""
    return User.objects.create(userName=name, password="x", passwordSalt=name, disable=False)


def _group(key: str, weight: int = 100) -> PermissionGroup:
    """创建权限组。"""
    return PermissionGroup.objects.create(
        key=key,
        name=key,
        weight=weight,
        builtin=False,
    )


def _join(user: User, group: PermissionGroup, *, expires_at=None) -> None:
    """加入权限组并失效用户权限快照。"""
    UserGroupMembership.objects.create(
        user=user,
        group=group,
        context_hash="global",
        contexts={},
        expires_at=expires_at,
    )
    invalidate_user_permissions(user.id)


def test_inherited_group_permission_is_resolved():
    """子组继承父组权限后应被识别为审批人。"""
    parent = _group("guard-parent")
    child = _group("guard-child")
    GroupPermissionNode.objects.create(group=parent, node="guard.center.access", value=True)
    GroupInheritance.objects.create(child=child, parent=parent, context_hash="global")
    user = _user("identity_inherit")
    _join(user, child)

    assert user.id in users_with_permission("guard.center.access")


def test_segment_wildcard_permission_is_resolved():
    """段级通配节点（如 guard.*）应匹配具体权限码。"""
    group = _group("guard-wildcard")
    GroupPermissionNode.objects.create(group=group, node="guard.*", value=True)
    user = _user("identity_wildcard")
    _join(user, group)

    assert user.id in users_with_permission("guard.center.access")


def test_denied_group_is_excluded():
    """显式拒绝节点必须让用户失去审批资格。"""
    allowed = _group("guard-allowed", weight=200)
    denied = _group("guard-denied", weight=300)
    GroupPermissionNode.objects.create(group=allowed, node="guard.center.access", value=True)
    GroupPermissionNode.objects.create(group=denied, node="guard.center.access", value=False)
    user = _user("identity_denied")
    _join(user, allowed)
    _join(user, denied)

    assert user.id not in users_with_permission("guard.center.access")


def test_expired_membership_is_excluded():
    """过期成员关系不再授予审批资格。"""
    group = _group("guard-expired")
    GroupPermissionNode.objects.create(group=group, node="guard.center.access", value=True)
    user = _user("identity_expired")
    _join(user, group, expires_at=timezone.now() - timedelta(minutes=1))

    assert user.id not in users_with_permission("guard.center.access")


def test_group_reviewers_require_access_policy_membership():
    """具备 group.approve 但不在集群访问策略内的用户不得成为审批人。"""
    node_group = Node_Group.objects.create(name="guard-scope-group")
    leader = _user("scope_leader")
    member = _user("scope_member")
    outsider = _user("scope_outsider")
    node_group.leader = leader
    node_group.save(update_fields=["leader"])
    GroupAccessPolicy.objects.create(group=node_group, user=member)

    approver_group = _group("group-approvers")
    GroupPermissionNode.objects.create(group=approver_group, node="group.approve", value=True)
    _join(member, approver_group)
    _join(outsider, approver_group)

    reviewers = group_reviewers(ScopeRef(kind="group", id=str(node_group.id)))
    assert leader.id in reviewers
    assert member.id in reviewers
    assert outsider.id not in reviewers

