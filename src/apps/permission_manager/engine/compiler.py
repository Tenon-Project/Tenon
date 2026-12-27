"""LP 权限快照编译器：基于全局组拓扑缓存 + O(1) 单用户查询展开组继承 DAG。"""
from __future__ import annotations

import math
from collections import deque
from datetime import datetime
from typing import Any

from django.db import connection
from django.db.models import Q
from django.utils import timezone

from src.apps.permission_manager.default_roles import SUPER_ADMIN_GROUP_KEY
from src.apps.permission_manager.engine.matcher import merge_contexts
from src.apps.permission_manager.engine.types import (
    CompiledMembership,
    CompiledRule,
    UserPermissionSnapshot,
)
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
    UserPermissionNode,
)
from src.util.cache_keys import CACHE_KEY_PERM_GRAPH, CACHE_TTL_PERM_CACHE

MAX_INHERITANCE_DEPTH = 16


def _min_expiry(current: float | None, candidate: float | None) -> float | None:
    """返回两个可选过期时间戳中的较早值。

    Args:
        current: 当前最早过期时间戳，或 None。
        candidate: 候选过期时间戳，或 None。

    Returns:
        较小的非空时间戳；两者均为 None 时返回 None。
    """
    if candidate is None:
        return current
    if current is None:
        return candidate
    return min(current, candidate)


def _active_expiry_q(now: datetime) -> Q:
    """构造筛选在 ``now`` 时刻仍未过期记录的 Django ``Q`` 条件。

    Args:
        now: 参考时间点。

    Returns:
        匹配 ``expires_at`` 为空或晚于 ``now`` 的 ``Q`` 对象。
    """
    return Q(expires_at__isnull=True) | Q(expires_at__gt=now)


def _graph_cache_key(generation: str | None = None) -> str:
    """构造组拓扑图缓存 key（按全局代次分代）。

    Args:
        generation: 可选的固定权限代次；缺省读取当前代次。

    Returns:
        带代次版本号的缓存键字符串。
    """
    from src.apps.auth.service import current_permission_generation

    gen = generation if generation is not None else current_permission_generation()
    return f"{CACHE_KEY_PERM_GRAPH}:v{gen}"


def _cache_bridge():
    """惰性导入鉴权服务的降级安全缓存读写与降级判定（避开 ``engine`` ↔ ``auth.service`` 循环导入）。

    Returns:
        ``(permission_cache_is_degraded, safe_cache_get, safe_cache_set)`` 三元组。
    """
    from src.apps.auth.service import (
        permission_cache_is_degraded,
        safe_cache_get,
        safe_cache_set,
    )

    return permission_cache_is_degraded, safe_cache_get, safe_cache_set


def _compute_graph_ttl(earliest_expiry_ts: float | None, now_ts: float) -> int:
    """计算不超过最早过期规则时间的有界缓存 TTL。

    Args:
        earliest_expiry_ts: 拓扑图中最早过期规则的 UNIX 时间戳，或 None。
        now_ts: 当前 UNIX 时间戳。

    Returns:
        限制在 ``[1, CACHE_TTL_PERM_CACHE]`` 范围内的缓存秒数。
    """
    if earliest_expiry_ts is None:
        return CACHE_TTL_PERM_CACHE
    remaining = earliest_expiry_ts - now_ts
    if remaining <= 0:
        return 1
    return max(1, min(CACHE_TTL_PERM_CACHE, int(math.ceil(remaining))))


def get_group_graph_snapshot(
    *,
    now: datetime | None = None,
    use_cache: bool = True,
    generation: str | None = None,
) -> dict[str, Any]:
    """获取全量启用权限组的拓扑与节点快照（跨用户共享缓存，消除并发回源热点）。

    Args:
        now: 指定时间点（指定时不读写共享缓存，保证时间语义确定）。
        use_cache: 是否允许读写共享缓存。
        generation: 读取开始时固定的全局代次；缺省读取当前代次。

    Returns:
        含 ``groups``、``parents_by_child``、``nodes_by_group`` 与 ``earliest_expiry_ts`` 的拓扑图字典。
    """
    permission_cache_is_degraded, safe_cache_get, safe_cache_set = _cache_bridge()

    current_time = now or timezone.now()
    now_ts = current_time.timestamp()

    cache_key = None
    in_atomic = bool(getattr(connection, "in_atomic_block", False))
    if use_cache and now is None and not in_atomic and not permission_cache_is_degraded():
        cache_key = _graph_cache_key(generation)
    if cache_key is not None:
        cached = safe_cache_get(cache_key)
        if isinstance(cached, dict):
            exp = cached.get("earliest_expiry_ts")
            if exp is None or float(exp) > now_ts:
                return cached

    active_q = _active_expiry_q(current_time)
    groups_map: dict[int, dict[str, Any]] = {}
    for row in PermissionGroup.objects.filter(disable=False).values(
        "id", "key", "name", "weight", "builtin", "badge_color"
    ):
        groups_map[int(row["id"])] = {
            "id": int(row["id"]),
            "key": str(row["key"]),
            "name": str(row["name"]),
            "weight": int(row["weight"]),
            "builtin": bool(row["builtin"]),
            "badge_color": str(row["badge_color"] or ""),
        }

    earliest_expiry: float | None = None
    parents_by_child: dict[int, list[dict[str, Any]]] = {}
    if groups_map:
        for row in GroupInheritance.objects.filter(
            active_q, parent__disable=False, child__disable=False
        ).values("child_id", "parent_id", "contexts", "expires_at"):
            child_id = int(row["child_id"])
            parent_id = int(row["parent_id"])
            if child_id not in groups_map or parent_id not in groups_map:
                continue
            exp_dt = row["expires_at"]
            exp_ts = exp_dt.timestamp() if exp_dt is not None else None
            earliest_expiry = _min_expiry(earliest_expiry, exp_ts)
            parents_by_child.setdefault(child_id, []).append(
                {
                    "parent_id": parent_id,
                    "contexts": dict(row["contexts"] or {}),
                    "expires_at_ts": exp_ts,
                }
            )

    nodes_by_group: dict[int, list[dict[str, Any]]] = {}
    if groups_map:
        for row in GroupPermissionNode.objects.filter(
            active_q, group__disable=False
        ).values("group_id", "node", "value", "contexts", "expires_at"):
            gid = int(row["group_id"])
            if gid not in groups_map:
                continue
            exp_dt = row["expires_at"]
            exp_ts = exp_dt.timestamp() if exp_dt is not None else None
            earliest_expiry = _min_expiry(earliest_expiry, exp_ts)
            nodes_by_group.setdefault(gid, []).append(
                {
                    "node": str(row["node"]),
                    "value": bool(row["value"]),
                    "contexts": dict(row["contexts"] or {}),
                    "expires_at_ts": exp_ts,
                }
            )

    graph = {
        "groups": groups_map,
        "parents_by_child": parents_by_child,
        "nodes_by_group": nodes_by_group,
        "earliest_expiry_ts": earliest_expiry,
    }
    if cache_key is not None:
        safe_cache_set(cache_key, graph, timeout=_compute_graph_ttl(earliest_expiry, now_ts))
    return graph


def _expand_group_dag_from_graph(
    seed_entries: list[tuple[int, tuple[tuple[str, str], ...], float | None]],
    graph: dict[str, Any],
    *,
    now_ts: float,
) -> tuple[list[tuple[dict[str, Any], int, tuple[str, ...], tuple[tuple[str, str], ...], float | None]], float | None]:
    """基于缓存的组拓扑图 BFS 展开所有可达父组（0 SQL，带环防护与上下文合并）。

    Args:
        seed_entries: 起始 ``(group_id, contexts, expiry_ts)`` 元组列表。
        graph: 预加载的组拓扑图字典。
        now_ts: 用于过滤过期继承边的当前 UNIX 时间戳。

    Returns:
        ``(展开后的权限组条目列表, 最早过期时间戳)`` 二元组。
    """
    if not seed_entries:
        return [], None

    groups_map: dict[int, dict[str, Any]] = graph["groups"]
    parents_by_child: dict[int, list[dict[str, Any]]] = graph["parents_by_child"]

    results: list[tuple[dict[str, Any], int, tuple[str, ...], tuple[tuple[str, str], ...], float | None]] = []
    earliest_expiry: float | None = None
    visited: set[tuple[int, tuple[tuple[str, str], ...]]] = set()
    queue: deque[tuple[dict[str, Any], int, tuple[str, ...], tuple[tuple[str, str], ...], float | None]] = deque()

    for group_id, ctx, exp_ts in seed_entries:
        group = groups_map.get(group_id)
        if group is None:
            continue
        earliest_expiry = _min_expiry(earliest_expiry, exp_ts)
        key = (group_id, ctx)
        if key not in visited:
            visited.add(key)
            queue.append((group, 0, (group["key"],), ctx, exp_ts))

    while queue:
        group, depth, chain, ctx, exp_ts = queue.popleft()
        results.append((group, depth, chain, ctx, exp_ts))
        if depth >= MAX_INHERITANCE_DEPTH:
            continue
        for link in parents_by_child.get(group["id"], ()):
            link_exp = link.get("expires_at_ts")
            if link_exp is not None and link_exp <= now_ts:
                continue
            parent = groups_map.get(link["parent_id"])
            if parent is None or parent["key"] in chain:
                continue
            link_ctx = tuple(sorted((str(k), str(v)) for k, v in (link.get("contexts") or {}).items()))
            merged = merge_contexts(ctx, link_ctx)
            if merged is None:
                continue
            combined_exp = _min_expiry(exp_ts, link_exp)
            earliest_expiry = _min_expiry(earliest_expiry, combined_exp)
            visit_key = (parent["id"], merged)
            if visit_key in visited:
                continue
            visited.add(visit_key)
            queue.append((parent, depth + 1, chain + (parent["key"],), merged, combined_exp))

    return results, earliest_expiry


def compile_user_snapshot(
    user_id: int,
    *,
    now: datetime | None = None,
    use_cache: bool = True,
) -> UserPermissionSnapshot:
    """编译用户的完整 LP 权限快照（命中组拓扑缓存时仅需 2 条单用户索引 SQL）。

    Args:
        user_id: 用户 ID。
        now: 指定时间点（指定时不使用共享缓存）。
        use_cache: 是否允许使用组拓扑共享缓存；事务内后置校验必须传 ``False``。

    Returns:
        编译后的 ``UserPermissionSnapshot``。
    """
    current_time = now or timezone.now()
    now_ts = current_time.timestamp()
    active_q = _active_expiry_q(current_time)

    in_atomic = bool(getattr(connection, "in_atomic_block", False))
    graph = get_group_graph_snapshot(now=now, use_cache=use_cache and now is None and not in_atomic)
    groups_map: dict[int, dict[str, Any]] = graph["groups"]
    nodes_by_group: dict[int, list[dict[str, Any]]] = graph["nodes_by_group"]

    # 1. 查询用户生效的权限组成员关系（仅 1 条按 user_id 索引的轻量查询）
    raw_memberships = list(
        UserGroupMembership.objects.filter(active_q, user_id=user_id).values(
            "group_id", "contexts", "expires_at"
        )
    )

    compiled_memberships: list[CompiledMembership] = []
    seed_groups: list[tuple[int, tuple[tuple[str, str], ...], float | None]] = []
    is_superuser = False
    max_weight = 0
    earliest_expiry: float | None = None

    for item in raw_memberships:
        gid = int(item["group_id"])
        group = groups_map.get(gid)
        if group is None:
            continue
        ctx = tuple(sorted((str(k), str(v)) for k, v in (item["contexts"] or {}).items()))
        exp_dt = item["expires_at"]
        exp_ts = exp_dt.timestamp() if exp_dt is not None else None
        earliest_expiry = _min_expiry(earliest_expiry, exp_ts)
        compiled_memberships.append(
            CompiledMembership(
                group_id=gid,
                group_key=group["key"],
                group_name=group["name"],
                weight=group["weight"],
                badge_color=group["badge_color"],
                builtin=group["builtin"],
                contexts=ctx,
                expires_at_ts=exp_ts,
            )
        )
        if not ctx and group["weight"] > max_weight:
            max_weight = group["weight"]
        if group["key"] == SUPER_ADMIN_GROUP_KEY and not ctx:
            is_superuser = True
        seed_groups.append((gid, ctx, exp_ts))

    compiled_memberships.sort(key=lambda m: (-m.weight, m.group_id))

    # 2. 在内存中展开组继承 DAG（0 SQL）
    expanded_groups, dag_expiry = _expand_group_dag_from_graph(seed_groups, graph, now_ts=now_ts)
    earliest_expiry = _min_expiry(earliest_expiry, dag_expiry)
    reachable_group_ids = tuple(sorted({g["id"] for g, _, _, _, _ in expanded_groups}))

    # 3. 从组拓扑缓存拼装所有可达组的生效权限节点（0 SQL）
    rules: list[CompiledRule] = []
    for group, depth, chain, group_ctx, group_exp in expanded_groups:
        if not group_ctx and group["key"] == SUPER_ADMIN_GROUP_KEY:
            is_superuser = True
        if not group_ctx and group["weight"] > max_weight:
            max_weight = group["weight"]
        for gnode in nodes_by_group.get(group["id"], ()):
            node_exp = gnode.get("expires_at_ts")
            if node_exp is not None and node_exp <= now_ts:
                continue
            node_ctx = tuple(sorted((str(k), str(v)) for k, v in (gnode.get("contexts") or {}).items()))
            merged_ctx = merge_contexts(group_ctx, node_ctx)
            if merged_ctx is None:
                continue
            combined_exp = _min_expiry(group_exp, node_exp)
            earliest_expiry = _min_expiry(earliest_expiry, combined_exp)
            rules.append(
                CompiledRule(
                    node=gnode["node"],
                    value=bool(gnode["value"]),
                    source_type="group",
                    source_group_id=group["id"],
                    source_group_key=group["key"],
                    source_group_name=group["name"],
                    weight=group["weight"],
                    depth=depth,
                    inheritance_chain=chain,
                    contexts=merged_ctx,
                    expires_at_ts=combined_exp,
                )
            )

    # 4. 加载用户直授权限节点（仅 1 条按 user_id 索引的轻量查询）
    for unode in UserPermissionNode.objects.filter(active_q, user_id=user_id).values(
        "node", "value", "contexts", "expires_at"
    ):
        ctx = tuple(sorted((str(k), str(v)) for k, v in (unode["contexts"] or {}).items()))
        exp_dt = unode["expires_at"]
        exp_ts = exp_dt.timestamp() if exp_dt is not None else None
        earliest_expiry = _min_expiry(earliest_expiry, exp_ts)
        rules.append(
            CompiledRule(
                node=str(unode["node"]),
                value=bool(unode["value"]),
                source_type="user",
                source_group_id=None,
                source_group_key="",
                source_group_name="",
                weight=0,
                depth=0,
                inheritance_chain=(),
                contexts=ctx,
                expires_at_ts=exp_ts,
            )
        )

    return UserPermissionSnapshot(
        user_id=user_id,
        is_superuser=is_superuser,
        max_weight=max_weight,
        memberships=tuple(compiled_memberships),
        rules=tuple(rules),
        earliest_expiry_ts=earliest_expiry,
        inherited_group_ids=reachable_group_ids,
    )


def compile_group_snapshot(
    group_id: int,
    *,
    now: datetime | None = None,
    use_cache: bool = True,
) -> UserPermissionSnapshot:
    """编译单个权限组（含其全部继承父组）的有效权限快照（命中组拓扑缓存时 0 SQL）。

    Args:
        group_id: 权限组 ID。
        now: 指定时间点（指定时不使用共享缓存）。
        use_cache: 是否允许使用组拓扑共享缓存；事务内后置校验必须传 ``False``。

    Returns:
        表示该权限组有效权限的 ``UserPermissionSnapshot``。
    """
    current_time = now or timezone.now()
    now_ts = current_time.timestamp()
    in_atomic = bool(getattr(connection, "in_atomic_block", False))
    graph = get_group_graph_snapshot(now=now, use_cache=use_cache and now is None and not in_atomic)
    group = graph["groups"].get(int(group_id))
    if group is None:
        return UserPermissionSnapshot(user_id=0)

    expanded_groups, earliest_expiry = _expand_group_dag_from_graph([(group["id"], (), None)], graph, now_ts=now_ts)
    reachable_group_ids = tuple(sorted({g["id"] for g, _, _, _, _ in expanded_groups}))
    is_superuser = any(g["key"] == SUPER_ADMIN_GROUP_KEY and not ctx for g, _, _, ctx, _ in expanded_groups)
    nodes_by_group: dict[int, list[dict[str, Any]]] = graph["nodes_by_group"]

    rules: list[CompiledRule] = []
    for item_group, depth, chain, group_ctx, group_exp in expanded_groups:
        for gnode in nodes_by_group.get(item_group["id"], ()):
            node_exp = gnode.get("expires_at_ts")
            if node_exp is not None and node_exp <= now_ts:
                continue
            node_ctx = tuple(sorted((str(k), str(v)) for k, v in (gnode.get("contexts") or {}).items()))
            merged_ctx = merge_contexts(group_ctx, node_ctx)
            if merged_ctx is None:
                continue
            combined_exp = _min_expiry(group_exp, node_exp)
            earliest_expiry = _min_expiry(earliest_expiry, combined_exp)
            rules.append(
                CompiledRule(
                    node=gnode["node"],
                    value=bool(gnode["value"]),
                    source_type="group",
                    source_group_id=item_group["id"],
                    source_group_key=item_group["key"],
                    source_group_name=item_group["name"],
                    weight=item_group["weight"],
                    depth=depth,
                    inheritance_chain=chain,
                    contexts=merged_ctx,
                    expires_at_ts=combined_exp,
                )
            )

    return UserPermissionSnapshot(
        user_id=0,
        is_superuser=is_superuser,
        max_weight=group["weight"],
        memberships=(
            CompiledMembership(
                group_id=group["id"],
                group_key=group["key"],
                group_name=group["name"],
                weight=group["weight"],
                badge_color=group["badge_color"],
                builtin=group["builtin"],
            ),
        ),
        rules=tuple(rules),
        earliest_expiry_ts=earliest_expiry,
        inherited_group_ids=reachable_group_ids,
    )
