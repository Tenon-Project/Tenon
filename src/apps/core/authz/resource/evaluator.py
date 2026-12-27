"""资源作用域授权核心裁决器（纯函数，无 ORM 副作用，便于单测与审计溯源）。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime, time as dt_time
from typing import Iterable

from django.utils import timezone

from src.apps.core.authz.resource.types import (
    CompiledGrant,
    MatchedGrantTrace,
    ResourceDecision,
)
from src.apps.permission_manager.engine.matcher import match_node_specificity

SCOPE_TIER_MAP: Mapping[str, int] = {
    "node": 3,
    "node_group": 2,
    "node_tag": 1,
    "global": 0,
}

# 节点级权限中属于“全局入口/全局只读”的特殊码，不得由 node.view_all 放行写/删/控权
_NODE_READ_GLOBAL_FALLBACK_CODES = frozenset({"node.view", "node.telemetry.read"})
_GROUP_READ_GLOBAL_FALLBACK_CODES = frozenset({"cluster.group.read"})


def is_grant_active(grant: CompiledGrant, *, now: datetime | None = None) -> bool:
    """判定单条授权在指定时刻（统一按项目本地时区）是否生效。"""
    current = now if now is not None else timezone.now()
    current_ts = current.timestamp()
    if grant.expires_at_ts is not None and grant.expires_at_ts <= current_ts:
        return False
    if not grant.schedule_enabled:
        return True

    local_dt = timezone.localtime(current)
    start_t: dt_time | None = grant.start_time
    end_t: dt_time | None = grant.end_time
    if start_t is None or end_t is None:
        weekday_bit = 1 << local_dt.weekday()
        return bool(int(grant.weekdays) & weekday_bit)

    local_t = local_dt.time()
    if start_t <= end_t:
        weekday_bit = 1 << local_dt.weekday()
        return bool(int(grant.weekdays) & weekday_bit) and (start_t <= local_t <= end_t)

    # 跨午夜时间窗（如 22:00 ~ 06:00）：星期约定为“窗口开始日”
    # - 22:00..23:59 段检查当天星期
    # - 00:00..06:00 段检查前一天星期
    if local_t >= start_t:
        return bool(int(grant.weekdays) & (1 << local_dt.weekday()))
    if local_t <= end_t:
        prev_weekday = (local_dt.weekday() - 1) % 7
        return bool(int(grant.weekdays) & (1 << prev_weekday))
    return False


def _best_pattern_match(patterns: Iterable[str], code: str, *, bonus_offset: int = 0) -> tuple[int, str] | None:
    """在权限码模式集合中找出与目标码特异度最高的匹配，返回 (特异度, 模式)。"""
    best_spec: int | None = None
    best_pattern = ""
    for raw in patterns:
        pattern = str(raw or "").strip()
        if not pattern:
            continue
        spec = match_node_specificity(pattern, code)
        if spec is None:
            continue
        adjusted = spec + bonus_offset
        if best_spec is None or adjusted > best_spec:
            best_spec = adjusted
            best_pattern = pattern
    if best_spec is None:
        return None
    return (best_spec, best_pattern)


def expand_grant_patterns(
    grant: CompiledGrant,
    role_patterns_by_key: Mapping[str, tuple[str, ...]],
    *,
    for_target_scope: str,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """返回授权命中的 (显式权限码元组, 角色模板展开权限码元组)。

    当集群授权（scope_type="node_group"）应用于成员节点（for_target_scope="node"）时：
    - 显式 permission_codes 直接参与匹配（例如给某集群显式授权/拒绝 node.terminal.connect 或 plugin.xxx）；
    - role_template 按其 ``implied_node_role_key`` 展开为成员节点角色权限（若模板本身为 node 角色或未设隐含节点角色，则仅使用其自身权限码中匹配的节点权限）。
    """
    explicit = grant.permission_codes
    tpl_patterns: list[str] = []
    if grant.role_template_key:
        if for_target_scope == "node" and grant.scope_type == "node_group":
            if grant.implied_node_role_key:
                tpl_patterns.extend(role_patterns_by_key.get(grant.implied_node_role_key, ()))
            # 若集群角色模板显式包含了 node.* 或 plugin.*，也可直接匹配
            tpl_patterns.extend(role_patterns_by_key.get(grant.role_template_key, ()))
        else:
            tpl_patterns.extend(role_patterns_by_key.get(grant.role_template_key, ()))
    return explicit, tuple(tpl_patterns)


def _trace_rank_key(trace: MatchedGrantTrace) -> tuple[int, int, int, int, int]:
    """确定性裁决排序键（值越大越优先）：

    1. 作用域特异度：node (3) > node_group (2) > node_tag (1) > global (0)
    2. 主体特异度：user (2) > permission_group (1) > owner/global (0)
    3. 组权重：weight 越大越优先（user 主体统一为 0）
    4. 匹配特异度：显式精确码 > 显式通配符 > 角色模板展开
    5. 同层冲突拒绝优先：deny (1) > allow (0)
    """
    deny_bonus = 1 if trace.effect == "deny" else 0
    return (
        trace.scope_tier,
        trace.principal_tier,
        trace.group_weight,
        trace.match_specificity,
        deny_bonus,
    )


def evaluate_resource_permission(
    *,
    permission_code: str,
    target_scope_type: str,
    target_scope_id: str,
    grants: Sequence[CompiledGrant],
    role_patterns_by_key: Mapping[str, tuple[str, ...]],
    group_weights: Mapping[int, int],
    is_disabled: bool = False,
    is_superuser: bool = False,
    owner_role_key: str = "",
    global_lp_allowed: bool = False,
    global_lp_view_all: bool = False,
    global_lp_wildcard_admin: bool = False,
    now: datetime | None = None,
) -> ResourceDecision:
    """在指定目标资源（节点或集群）上裁决单个权限码。"""
    clean_code = str(permission_code or "").strip()

    if is_disabled:
        return ResourceDecision(
            allowed=False,
            permission_code=clean_code,
            scope_type=target_scope_type,
            scope_id=target_scope_id,
            reason="disabled",
        )

    if is_superuser:
        return ResourceDecision(
            allowed=True,
            permission_code=clean_code,
            scope_type=target_scope_type,
            scope_id=target_scope_id,
            reason="super_admin",
        )

    traces: list[MatchedGrantTrace] = []
    for grant in grants:
        if not is_grant_active(grant, now=now):
            continue
        explicit_patterns, tpl_patterns = expand_grant_patterns(
            grant, role_patterns_by_key, for_target_scope=target_scope_type
        )
        # 显式权限码优先于模板展开（+2000 偏移）
        best_explicit = _best_pattern_match(explicit_patterns, clean_code, bonus_offset=2000)
        best_tpl = _best_pattern_match(tpl_patterns, clean_code, bonus_offset=0)
        matched = best_explicit if best_explicit is not None else best_tpl
        if matched is None:
            continue

        spec_score, matched_pattern = matched
        principal_tier = 2 if grant.principal_type == "user" else 1
        g_weight = 0 if principal_tier == 2 else int(group_weights.get(grant.principal_id, 0))
        traces.append(
            MatchedGrantTrace(
                grant_id=grant.grant_id,
                source="resource_grant",
                effect=grant.effect,
                scope_type=grant.scope_type,
                scope_id=grant.scope_id,
                principal_type=grant.principal_type,
                principal_id=grant.principal_id,
                role_template_key=grant.role_template_key,
                matched_pattern=matched_pattern,
                scope_tier=SCOPE_TIER_MAP.get(grant.scope_type, 0),
                principal_tier=principal_tier,
                group_weight=g_weight,
                match_specificity=spec_score,
            )
        )

    if traces:
        traces.sort(key=_trace_rank_key, reverse=True)
        winner = traces[0]
        return ResourceDecision(
            allowed=(winner.effect == "allow"),
            permission_code=clean_code,
            scope_type=target_scope_type,
            scope_id=target_scope_id,
            reason="resource_grant",
            matched_trace=winner,
            overridden_traces=tuple(traces[1:]),
        )

    # 无显式资源授权命中时，检查归属基线（Node.creator -> node_admin；Node_Group.leader -> cluster_admin）
    if owner_role_key:
        owner_patterns = role_patterns_by_key.get(owner_role_key, ())
        owner_match = _best_pattern_match(owner_patterns, clean_code, bonus_offset=0)
        if owner_match is not None:
            spec_score, matched_pattern = owner_match
            trace = MatchedGrantTrace(
                grant_id="",
                source="owner_baseline",
                effect="allow",
                scope_type=target_scope_type,
                scope_id=target_scope_id,
                principal_type="owner",
                principal_id=None,
                role_template_key=owner_role_key,
                matched_pattern=matched_pattern,
                scope_tier=SCOPE_TIER_MAP.get(target_scope_type, 0),
                principal_tier=0,
                group_weight=0,
                match_specificity=spec_score,
            )
            return ResourceDecision(
                allowed=True,
                permission_code=clean_code,
                scope_type=target_scope_type,
                scope_id=target_scope_id,
                reason="owner_baseline",
                matched_trace=trace,
            )

    # 全局 LP 回落：
    # 1. 全局只读查看（node.view_all / cluster.group.view_all）仅放行读可见性，绝不放行写/删/控制动作；
    # 2. 全局管理员（拥有全局 node.* / cluster.* 等通配或全局管理权限，如 admin 组）按 Global LP 裁决。
    read_fallback = (
        (target_scope_type == "node" and clean_code in _NODE_READ_GLOBAL_FALLBACK_CODES and global_lp_view_all)
        or (target_scope_type == "node_group" and clean_code in _GROUP_READ_GLOBAL_FALLBACK_CODES and global_lp_view_all)
    )
    if read_fallback or (global_lp_wildcard_admin and global_lp_allowed):
        trace = MatchedGrantTrace(
            grant_id="",
            source="global_lp",
            effect="allow",
            scope_type="global",
            scope_id="",
            principal_type="global",
            principal_id=None,
            role_template_key="",
            matched_pattern=clean_code,
            scope_tier=0,
            principal_tier=0,
            group_weight=0,
            match_specificity=1000,
        )
        return ResourceDecision(
            allowed=True,
            permission_code=clean_code,
            scope_type=target_scope_type,
            scope_id=target_scope_id,
            reason="global_lp",
            matched_trace=trace,
        )

    return ResourceDecision(
        allowed=False,
        permission_code=clean_code,
        scope_type=target_scope_type,
        scope_id=target_scope_id,
        reason="default_deny",
    )
