"""LP 权限解析与溯源裁决器。"""
from __future__ import annotations

import time
from collections.abc import Iterable, Mapping, Sequence

from src.apps.permission_manager.engine.matcher import context_matches, match_node_specificity
from src.apps.permission_manager.engine.types import (
    MatchedRuleTrace,
    PermissionDecision,
    UserPermissionSnapshot,
)


def _rank_key(trace: MatchedRuleTrace) -> tuple[int, int, int, int, int, int]:
    """裁决排序键（值越大越优先）：

    1. 来源层级：用户直授 (2) > 组节点 (1)
    2. 组权重：weight 越大越优先（用户节点统一视作 0，因为 source_tier 已占优）
    3. 上下文特异度：匹配的上下文键数量越多越优先
    4. 节点特异度：精确 (1000) > 段级通配 (500+) > 子树通配 (100+) > 全局 * (1)
    5. 同级冲突拒绝优先：False (1) > True (0)
    6. 继承跳数：depth 越短越优先（取负值）
    """
    source_tier = 2 if trace.source_type == "user" else 1
    effective_weight = 0 if source_tier == 2 else trace.weight
    deny_bonus = 1 if not trace.value else 0
    return (
        source_tier,
        effective_weight,
        trace.ctx_specificity,
        trace.node_specificity,
        deny_bonus,
        -trace.depth,
    )


def resolve_permission(
    snapshot: UserPermissionSnapshot,
    code: str,
    context: Mapping[str, str] | None = None,
    *,
    now_ts: float | None = None,
) -> PermissionDecision:
    """在指定上下文中解析单个权限码并返回完整裁决与溯源信息。"""
    clean_code = str(code or "").strip()
    query_ctx = {str(k): str(v) for k, v in (context or {}).items() if k and v is not None and str(v) != ""}
    query_ctx_tuple = tuple(sorted(query_ctx.items()))

    if snapshot.is_superuser:
        return PermissionDecision(
            allowed=True,
            code=clean_code,
            value=True,
            reason="super_admin",
            query_contexts=query_ctx_tuple,
        )

    current_ts = now_ts if now_ts is not None else time.time()
    candidates: list[MatchedRuleTrace] = []

    for rule in snapshot.rules:
        if rule.expires_at_ts is not None and rule.expires_at_ts <= current_ts:
            continue
        if not context_matches(rule.contexts, query_ctx):
            continue
        specificity = match_node_specificity(rule.node, clean_code)
        if specificity is None:
            continue
        candidates.append(
            MatchedRuleTrace(
                node=rule.node,
                value=rule.value,
                source_type=rule.source_type,
                source_group_key=rule.source_group_key,
                source_group_name=rule.source_group_name,
                weight=rule.weight,
                depth=rule.depth,
                inheritance_chain=rule.inheritance_chain,
                contexts=rule.contexts,
                node_specificity=specificity,
                ctx_specificity=len(rule.contexts),
                expires_at_ts=rule.expires_at_ts,
            )
        )

    if not candidates:
        return PermissionDecision(
            allowed=False,
            code=clean_code,
            value=None,
            reason="default_deny",
            query_contexts=query_ctx_tuple,
        )

    candidates.sort(key=_rank_key, reverse=True)
    winner = candidates[0]
    return PermissionDecision(
        allowed=winner.value,
        code=clean_code,
        value=winner.value,
        reason="user" if winner.source_type == "user" else "group",
        matched_rule=winner,
        overridden_rules=tuple(candidates[1:]),
        query_contexts=query_ctx_tuple,
    )


def resolve_permission_in_contexts(
    snapshot: UserPermissionSnapshot,
    code: str,
    contexts: Mapping[str, str] | Sequence[Mapping[str, str]] | None = None,
    *,
    now_ts: float | None = None,
) -> PermissionDecision:
    """支持单个或多个候选上下文的权限裁决（例如节点同属多个节点组时）。

    从所有候选上下文收集全部命中规则后统一按 LP 优先级排序，确保更高权重或更具体的
    显式拒绝在跨组上下文场景下依然生效（不会因另一个组允许而绕过拒绝）。
    """
    if contexts is None:
        return resolve_permission(snapshot, code, None, now_ts=now_ts)
    if isinstance(contexts, Mapping):
        return resolve_permission(snapshot, code, contexts, now_ts=now_ts)
    ctx_list = [c for c in contexts if isinstance(c, Mapping)]
    if not ctx_list:
        return resolve_permission(snapshot, code, None, now_ts=now_ts)
    if len(ctx_list) == 1:
        return resolve_permission(snapshot, code, ctx_list[0], now_ts=now_ts)

    if snapshot.is_superuser:
        return PermissionDecision(
            allowed=True,
            code=str(code or "").strip(),
            value=True,
            reason="super_admin",
        )

    all_matches: list[MatchedRuleTrace] = []
    seen_keys: set[tuple] = set()
    for ctx in ctx_list:
        decision = resolve_permission(snapshot, code, ctx, now_ts=now_ts)
        traces = ([decision.matched_rule] if decision.matched_rule else []) + list(decision.overridden_rules)
        for tr in traces:
            dedupe = (tr.source_type, tr.source_group_key, tr.node, tr.value, tr.contexts, tr.depth)
            if dedupe not in seen_keys:
                seen_keys.add(dedupe)
                all_matches.append(tr)

    if not all_matches:
        return PermissionDecision(
            allowed=False,
            code=str(code or "").strip(),
            value=None,
            reason="default_deny",
        )

    all_matches.sort(key=_rank_key, reverse=True)
    winner = all_matches[0]
    return PermissionDecision(
        allowed=winner.value,
        code=str(code or "").strip(),
        value=winner.value,
        reason="user" if winner.source_type == "user" else "group",
        matched_rule=winner,
        overridden_rules=tuple(all_matches[1:]),
    )


def resolve_effective_codes(
    snapshot: UserPermissionSnapshot,
    catalog_codes: Iterable[str],
    context: Mapping[str, str] | None = None,
    *,
    now_ts: float | None = None,
) -> dict[str, PermissionDecision]:
    """批量解析目录中所有权限码在指定上下文下的有效裁决。"""
    ts = now_ts if now_ts is not None else time.time()
    return {
        code: resolve_permission(snapshot, code, context, now_ts=ts)
        for code in catalog_codes
    }
