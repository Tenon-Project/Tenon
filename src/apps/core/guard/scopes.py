"""内置资源范围提供者：system / group / node。"""
from __future__ import annotations

from src.apps.core.guard.contracts import ScopeProviderSpec, ScopeRef
from src.apps.core.guard.services.identity import (
    enabled_users,
    group_leaders,
    scope_group_ids,
    users_with_permission,
)


def _node_group_id(scope: ScopeRef) -> int | None:
    """按 node 范围查所属集群。"""
    from src.apps.node_manager.models import Node

    try:
        node = Node.objects.filter(uuid=scope.id).only("group_id").first()
    except Exception:
        return None
    return int(node.group_id) if node is not None and node.group_id else None


def _scope_group_ids(scope: ScopeRef) -> tuple[int, ...]:
    """统一提取 group 范围（node 范围取所属集群）。"""
    if scope.kind == "node":
        group_id = _node_group_id(scope)
        return (group_id,) if group_id else ()
    return scope_group_ids(scope)


def group_reviewers(scope: ScopeRef) -> frozenset[int]:
    """集群审批人：leader + 具备 group.approve 的访问策略成员。"""
    from src.apps.group.manager.models import GroupAccessPolicy

    group_ids = _scope_group_ids(scope)
    if not group_ids:
        return frozenset()
    members = frozenset(
        GroupAccessPolicy.objects.filter(group_id__in=group_ids).values_list(
            "user_id", flat=True
        )
    )
    approvers = users_with_permission("group.approve")
    return enabled_users(group_leaders(group_ids) | (approvers & members))


def group_viewers(scope: ScopeRef) -> frozenset[int]:
    """集群只读可见成员：访问策略成员 + leader。"""
    from src.apps.group.manager.models import GroupAccessPolicy

    group_ids = _scope_group_ids(scope)
    if not group_ids:
        return frozenset()
    members = set(
        GroupAccessPolicy.objects.filter(group_id__in=group_ids).values_list(
            "user_id", flat=True
        )
    )
    return enabled_users(frozenset(members) | group_leaders(group_ids))


def system_viewers(scope: ScopeRef) -> frozenset[int]:
    """system 范围：拥有审批中心访问权限的用户。"""
    return users_with_permission("guard.center.access")


def build_scope_providers() -> tuple[ScopeProviderSpec, ...]:
    """返回内置范围提供者声明。"""
    return (
        ScopeProviderSpec(
            kind="system",
            owner="guard",
            reviewers=None,
            viewers=system_viewers,
        ),
        ScopeProviderSpec(
            kind="group",
            owner="group_manager",
            reviewers=group_reviewers,
            viewers=group_viewers,
        ),
        ScopeProviderSpec(
            kind="node",
            owner="node_manager",
            reviewers=group_reviewers,
            viewers=group_viewers,
        ),
    )
