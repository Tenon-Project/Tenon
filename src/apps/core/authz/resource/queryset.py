"""海量节点/集群列表 SQL 索引下推过滤构造器。

避免拉取全表节点进 Python 内存逐条裁决：先仅加载当前用户（及其继承权限组）
的生效 ResourceGrant（通常仅数条至数十条），再把每条授权编译成
``(排名键, 效果, 条件表达式)`` 三元组下推至数据库索引分页。

排名键与 :func:`evaluate_resource_permission` 的裁决排序键完全一致
（作用域层级 > 主体层级 > 组权重 > 匹配特异度 > 同级拒绝优先），上下文传播
与单点裁决共用同一套上下文合并语义，因此列表过滤与 ``can_node`` /
``can_group`` 对同一资源恒返回一致结论。
"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from django.db.models import Exists, OuterRef, Q, QuerySet

from src.apps.core.authz.resource.evaluator import (
    SCOPE_TIER_MAP,
    _best_pattern_match,
    expand_grant_patterns,
    is_grant_active,
)
from src.apps.core.authz.resource.types import CompiledGrant, ContextCondition

_NODE_TARGET = "node"
_GROUP_TARGET = "node_group"


@dataclass(frozen=True)
class _DecisionEntry:
    """单条授权编译结果：排名键、效果与 SQL 条件。"""

    rank: tuple[int, int, int, int, int]
    effect: str
    predicate: Q


def _safe_uuid(value: str) -> UUID | None:
    """安全解析 UUID；非法输入返回 None。"""
    try:
        return UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        return None


def _safe_int(value: str) -> int | None:
    """安全解析整数；非法输入返回 None。"""
    try:
        return int(str(value))
    except (ValueError, TypeError):
        return None


def _node_in_group_q(group_id: int) -> Q:
    """节点通过静态成员关系或动态解析归属于某节点组的条件。"""
    from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution

    return Q(
        Exists(NodeGroupMembership.objects.filter(node_id=OuterRef("pk"), group_id=group_id))
    ) | Q(Exists(NodeGroupResolution.objects.filter(node_id=OuterRef("pk"), group_id=group_id)))


def _node_has_tag_q(tag_id: int) -> Q:
    """节点带有某标签的条件。"""
    from src.apps.node_manager.models import Node

    return Q(Exists(Node.tags.through.objects.filter(node_id=OuterRef("pk"), node_tag_id=tag_id)))


def _node_owner_q(user_id: int) -> list[Q]:
    """节点归属基线条件：创建者或所属节点组负责人。"""
    from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution

    return [
        Q(creator_id=user_id),
        Q(Exists(NodeGroupMembership.objects.filter(node_id=OuterRef("pk"), group__leader_id=user_id))),
        Q(Exists(NodeGroupResolution.objects.filter(node_id=OuterRef("pk"), group__leader_id=user_id))),
    ]


def _or_all(predicates: Sequence[Q]) -> Q | None:
    """按 OR 合并条件；空序列返回 ``None`` 表示无条件可用。"""
    combined: Q | None = None
    for predicate in predicates:
        combined = predicate if combined is None else (combined | predicate)
    return combined


def _below(higher: Q | None, predicate: Q) -> Q:
    """返回仅在更高排名记录未命中时才成立的条件。"""
    if higher is None:
        return predicate
    return predicate & ~higher


def _combine_decisions(entries: Sequence[_DecisionEntry], fallback: Q | None) -> Q | None:
    """按排名从高到低合并为「未被更高排名否决」的允许条件。

    同一排名并列的记录若效果不一致（理论上不会出现，拒绝优先已进入排名键），
    保守视为不允许；未被任何授权命中的记录回落到归属基线或全局基线。
    """
    if not entries:
        return fallback
    ranks = sorted({entry.rank for entry in entries}, reverse=True)
    higher: Q | None = None
    allow_parts: list[Q] = []
    for rank in ranks:
        members = [entry for entry in entries if entry.rank == rank]
        class_predicate = _or_all([member.predicate for member in members])
        if class_predicate is None:
            continue
        if all(member.effect == "allow" for member in members):
            allow_parts.append(_below(higher, class_predicate))
        higher = class_predicate if higher is None else (higher | class_predicate)
    allowed = _or_all(allow_parts)
    if fallback is not None:
        fallback_part = _below(higher, fallback)
        allowed = fallback_part if allowed is None else (allowed | fallback_part)
    return allowed


def _node_scope_predicate(scope_type: str, scope_id: str) -> Q | None:
    """节点目标上某授权的作用域条件；作用域在该目标族上不可满足时返回 ``None``。"""
    if scope_type == "node":
        node_uuid = _safe_uuid(scope_id)
        return None if node_uuid is None else Q(uuid=node_uuid)
    if scope_type == "node_group":
        group_id = _safe_int(scope_id)
        return None if group_id is None else _node_in_group_q(group_id)
    if scope_type == "node_tag":
        tag_id = _safe_int(scope_id)
        return None if tag_id is None else _node_has_tag_q(tag_id)
    return None


def _group_scope_predicate(scope_type: str, scope_id: str) -> Q | None:
    """集群目标上某授权的作用域条件；非集群作用域在该目标族上不可满足。"""
    if scope_type != "node_group":
        return None
    group_id = _safe_int(scope_id)
    return None if group_id is None else Q(id=group_id)


def _node_context_predicate(condition: ContextCondition) -> Q | None:
    """把节点目标上的上下文条件编译为 SQL 条件；节点不可能满足时返回 ``None``。"""
    predicate: Q | None = None
    for key, value in condition:
        if key == "node":
            node_uuid = _safe_uuid(value)
            part: Q | None = None if node_uuid is None else Q(uuid=node_uuid)
        elif key == "node_group":
            group_id = _safe_int(value)
            part = None if group_id is None else _node_in_group_q(group_id)
        else:
            part = None
        if part is None:
            return None
        predicate = part if predicate is None else (predicate & part)
    return Q() if predicate is None else predicate


def _group_context_predicate(condition: ContextCondition) -> Q | None:
    """把集群目标上的上下文条件编译为 SQL 条件；集群不可能满足时返回 ``None``。"""
    predicate: Q | None = None
    for key, value in condition:
        if key != "node_group":
            return None
        group_id = _safe_int(value)
        if group_id is None:
            return None
        part = Q(id=group_id)
        predicate = part if predicate is None else (predicate & part)
    return Q() if predicate is None else predicate


def _grant_conditions(
    grant: CompiledGrant,
    group_conditions: Mapping[int, Sequence[ContextCondition]] | None,
) -> tuple[ContextCondition, ...] | None:
    """授权主体对当前用户的生效上下文条件集合；``None`` 表示该授权完全不生效。"""
    if grant.principal_type != "permission_group":
        return ((),)
    if not group_conditions:
        return None
    conditions = group_conditions.get(int(grant.principal_id))
    if not conditions:
        return None
    return tuple(conditions)


def _grant_predicate(
    grant: CompiledGrant,
    *,
    target: str,
    group_conditions: Mapping[int, Sequence[ContextCondition]] | None,
) -> Q | None:
    """把单条授权编译为可选 SQL 条件（作用域条件 AND 上下文条件）。"""
    if target == _NODE_TARGET:
        scope_predicate = _node_scope_predicate(grant.scope_type, grant.scope_id)
        condition_builder = _node_context_predicate
    else:
        scope_predicate = _group_scope_predicate(grant.scope_type, grant.scope_id)
        condition_builder = _group_context_predicate
    if scope_predicate is None:
        return None

    conditions = _grant_conditions(grant, group_conditions)
    if conditions is None:
        return None
    context_parts: list[Q] = []
    for condition in conditions:
        part = condition_builder(condition)
        if part is not None:
            context_parts.append(part)
    if not context_parts:
        return None
    context_predicate = _or_all(context_parts)
    if context_predicate is None:
        return scope_predicate
    return scope_predicate & context_predicate


def _compile_entries(
    grants: Sequence[CompiledGrant],
    permission_code: str,
    role_patterns_by_key: Mapping[str, tuple[str, ...]],
    group_weights: Mapping[int, int],
    group_conditions: Mapping[int, Sequence[ContextCondition]] | None,
    *,
    target: str,
    now: datetime | None,
) -> list[_DecisionEntry]:
    """把适用授权编译成带完整排名键的决策条目。"""
    entries: list[_DecisionEntry] = []
    for grant in grants:
        if target == _GROUP_TARGET and grant.scope_type != "node_group":
            continue
        if not is_grant_active(grant, now=now):
            continue
        explicit_patterns, tpl_patterns = expand_grant_patterns(
            grant, role_patterns_by_key, for_target_scope=target
        )
        best_explicit = _best_pattern_match(explicit_patterns, permission_code, bonus_offset=2000)
        best_tpl = _best_pattern_match(tpl_patterns, permission_code, bonus_offset=0)
        matched = best_explicit if best_explicit is not None else best_tpl
        if matched is None:
            continue
        spec_score, _pattern = matched
        predicate = _grant_predicate(grant, target=target, group_conditions=group_conditions)
        if predicate is None:
            continue
        principal_tier = 2 if grant.principal_type == "user" else 1
        group_weight = 0 if principal_tier == 2 else int(group_weights.get(grant.principal_id, 0))
        deny_bonus = 1 if grant.effect == "deny" else 0
        rank = (SCOPE_TIER_MAP.get(grant.scope_type, 0), principal_tier, group_weight, spec_score, deny_bonus)
        entries.append(_DecisionEntry(rank=rank, effect=grant.effect, predicate=predicate))
    return entries


def build_visible_nodes_queryset(
    *,
    base_qs: QuerySet,
    user_id: int,
    permission_code: str,
    grants: Sequence[CompiledGrant],
    role_patterns_by_key: Mapping[str, tuple[str, ...]],
    group_weights: Mapping[int, int] | None = None,
    group_conditions: Mapping[int, Sequence[ContextCondition]] | None = None,
    is_disabled: bool,
    is_superuser: bool,
    global_allow_all: bool,
    owner_allows_code: bool,
    now: datetime | None = None,
) -> QuerySet:
    """构造下推至 SQL 的可见/可操作节点 QuerySet（与单资源裁决优先级完全一致）。"""
    if is_disabled:
        return base_qs.none()
    if is_superuser:
        return base_qs

    entries = _compile_entries(
        grants,
        permission_code,
        role_patterns_by_key,
        group_weights or {},
        group_conditions,
        target=_NODE_TARGET,
        now=now,
    )

    if global_allow_all and not entries:
        return base_qs

    fallback: Q | None = None
    if global_allow_all:
        fallback = Q()
    elif owner_allows_code:
        fallback = _or_all(_node_owner_q(user_id))

    allowed = _combine_decisions(entries, fallback)
    if allowed is None:
        return base_qs.none()
    return base_qs.filter(allowed).distinct()


def build_visible_groups_queryset(
    *,
    base_qs: QuerySet,
    user_id: int,
    permission_code: str,
    grants: Sequence[CompiledGrant],
    role_patterns_by_key: Mapping[str, tuple[str, ...]],
    group_weights: Mapping[int, int] | None = None,
    group_conditions: Mapping[int, Sequence[ContextCondition]] | None = None,
    is_disabled: bool,
    is_superuser: bool,
    global_allow_all: bool,
    owner_allows_code: bool,
    now: datetime | None = None,
) -> QuerySet:
    """构造下推至 SQL 的可见/可操作集群 QuerySet（与单资源裁决优先级完全一致）。"""
    if is_disabled:
        return base_qs.none()
    if is_superuser:
        return base_qs

    entries = _compile_entries(
        grants,
        permission_code,
        role_patterns_by_key,
        group_weights or {},
        group_conditions,
        target=_GROUP_TARGET,
        now=now,
    )

    if global_allow_all and not entries:
        return base_qs

    fallback: Q | None = None
    if global_allow_all:
        fallback = Q()
    elif owner_allows_code:
        fallback = Q(leader_id=user_id)

    allowed = _combine_decisions(entries, fallback)
    if allowed is None:
        return base_qs.none()
    return base_qs.filter(allowed).distinct()
