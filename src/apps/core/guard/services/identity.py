"""Guard 与身份/权限引擎之间的查询适配。

审批人来源必须与宿主 LP 权限引擎保持同一结论。这里先按 group/user 权限节点
缩小候选人集合，再逐个用 ``AuthorizationService`` 权威裁决，避免另写一套
通配符、context 与权重规则。
"""
from __future__ import annotations

from src.apps.core.guard.contracts import ScopeRef


def user_is_enabled(user_id: int) -> bool:
    """判断用户是否存在且启用。"""
    from src.apps.user_manager.models import User

    return User.objects.filter(id=user_id, disable=False).exists()


def enabled_users(user_ids: set[int] | frozenset[int]) -> frozenset[int]:
    """过滤出启用的用户。"""
    normalized = {int(item) for item in user_ids if int(item) > 0}
    if not normalized:
        return frozenset()
    from src.apps.user_manager.models import User

    return frozenset(
        User.objects.filter(id__in=normalized, disable=False).values_list("id", flat=True)
    )


def users_with_role(role_key: str) -> frozenset[int]:
    """查询所属权限组 key 的启用用户。"""
    from django.utils import timezone

    from src.apps.permission_manager.models import UserGroupMembership

    normalized = str(role_key or "").strip()
    if not normalized:
        return frozenset()
    user_ids = (
        UserGroupMembership.objects.filter(
            group__key=normalized,
            group__disable=False,
        )
        .filter(models_expiry_null_or_future(timezone.now()))
        .values_list("user_id", flat=True)
    )
    return enabled_users(frozenset(user_ids))


def first_super_admin_id() -> int | None:
    """返回编号最小的启用超级管理员，用于自动化负责人兜底。"""
    from src.apps.core.authz.service import default_authorization_service as authz
    from src.apps.user_manager.models import User

    for user in User.objects.filter(disable=False).order_by("id").only("id"):
        if authz.is_superuser(user):
            return int(user.id)
    return None


def users_with_permission(permission_code: str) -> frozenset[int]:
    """查询最终被 LP 引擎判定拥有权限码的启用用户。

    先按权限节点缩小候选组/用户，再由 ``AuthorizationService`` 对每个候选人
    重新裁决，确保通配符、继承、context、权重与拒绝节点结论一致。
    """
    from django.utils import timezone

    from src.apps.core.authz.service import default_authorization_service as authz
    from src.apps.permission_manager.engine.matcher import match_node_specificity
    from src.apps.permission_manager.models import (
        GroupInheritance,
        GroupPermissionNode,
        PermissionGroup,
        UserGroupMembership,
        UserPermissionNode,
    )
    from src.apps.user_manager.models import User

    normalized = str(permission_code or "").strip()
    if not normalized:
        return frozenset()
    now = timezone.now()

    allowed_groups: set[int] = set()
    from django.db.models import Q

    node_filter = Q(node__in=_candidate_nodes(normalized)) | Q(node__contains="*")
    for node in GroupPermissionNode.objects.filter(node_filter, value=True).only(
        "group_id", "node", "expires_at"
    ):
        if node.expires_at is not None and node.expires_at <= now:
            continue
        if match_node_specificity(node.node, normalized) is not None:
            allowed_groups.add(node.group_id)
    if allowed_groups:
        allowed_groups = _with_descendants(
            allowed_groups,
            GroupInheritance,
            PermissionGroup,
            now,
        )

    candidate_user_ids: set[int] = set(
        UserGroupMembership.objects.filter(
            group_id__in=allowed_groups,
            group__disable=False,
        )
        .filter(models_expiry_null_or_future(now))
        .values_list("user_id", flat=True)
    )
    direct_user_ids: set[int] = set()
    for node in UserPermissionNode.objects.filter(node_filter, value=True).only(
        "user_id", "node", "expires_at"
    ):
        if node.expires_at is not None and node.expires_at <= now:
            continue
        if match_node_specificity(node.node, normalized) is not None:
            direct_user_ids.add(node.user_id)
    candidate_user_ids.update(direct_user_ids)

    result: set[int] = set()
    for user in User.objects.filter(id__in=candidate_user_ids, disable=False).only("id"):
        if authz.check_user_permission(user, normalized):
            result.add(user.id)
    return frozenset(result)


def _candidate_nodes(permission_code: str) -> tuple[str, ...]:
    """返回可能匹配权限码的精确/前缀节点集合。"""
    parts = permission_code.split(".")
    candidates = {"all", "*", permission_code}
    for index in range(1, len(parts)):
        candidates.add(".".join(parts[:index]) + ".*")
    return tuple(candidates)


def _with_descendants(group_ids: set[int], inheritance_model, group_model, now) -> set[int]:
    """把直接持有权限的组扩展到所有子组。"""
    result = set(group_ids)
    frontier = set(group_ids)
    while frontier:
        children = set(
            inheritance_model.objects.filter(
                parent_id__in=frontier,
                child__disable=False,
            )
            .filter(models_expiry_null_or_future(now))
            .values_list("child_id", flat=True)
        )
        children -= result
        if not children:
            break
        result.update(children)
        frontier = children
    return {item for item in result if group_model.objects.filter(id=item, disable=False).exists()}


def models_expiry_null_or_future(now):
    """构造继承链接或成员关系未过期的查询条件。"""
    from django.db.models import Q

    return Q(expires_at__isnull=True) | Q(expires_at__gt=now)


def scope_group_ids(scope: ScopeRef | None) -> tuple[int, ...]:
    """从范围链提取集群 ID。"""
    if scope is None:
        return ()
    result: list[int] = []
    for item in scope.chain():
        if item.kind != "group":
            continue
        try:
            result.append(int(item.id))
        except (TypeError, ValueError):
            continue
    return tuple(result)


def group_leaders(group_ids: tuple[int, ...]) -> frozenset[int]:
    """返回集群负责人。"""
    if not group_ids:
        return frozenset()
    from src.apps.group.manager.models import Node_Group

    return frozenset(
        Node_Group.objects.filter(id__in=group_ids)
        .exclude(leader_id=None)
        .values_list("leader_id", flat=True)
    )
