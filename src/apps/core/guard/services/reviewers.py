"""审批人来源解析。

动态候选人不落库；这里只负责把「范围审批人 / 角色 / 权限码 / 指定用户 /
插件解析器」统一解析为当前有效用户集合。
"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.core.guard.contracts import ReviewerSourceRef, ScopeRef
from src.apps.core.guard.registry import GuardRegistry
from src.apps.core.guard.services.identity import (
    enabled_users,
    users_with_permission,
    users_with_role,
)


def resolve_source(
    source: ReviewerSourceRef,
    scope: ScopeRef | None,
    registry: GuardRegistry,
    context: Mapping[str, object] | None = None,
) -> frozenset[int]:
    """解析单个审批人来源。"""
    if source.kind == "scope_reviewers":
        return enabled_users(registry.reviewers_for_scope(scope))
    if source.kind == "role":
        return users_with_role(source.value)
    if source.kind == "permission":
        return users_with_permission(source.value)
    if source.kind == "user":
        try:
            user_id = int(source.value)
        except (TypeError, ValueError):
            return frozenset()
        return enabled_users({user_id})
    if source.kind == "plugin":
        return enabled_users(registry.resolve_reviewer_source(source.value, scope, context))
    return frozenset()


def resolve_sources(
    sources: tuple[ReviewerSourceRef, ...],
    scope: ScopeRef | None,
    registry: GuardRegistry,
    context: Mapping[str, object] | None = None,
) -> frozenset[int]:
    """解析并合并多个来源。"""
    result: set[int] = set()
    for source in sources:
        result.update(resolve_source(source, scope, registry, context))
    return frozenset(result)
