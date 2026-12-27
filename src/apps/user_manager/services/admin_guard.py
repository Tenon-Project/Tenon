"""用户与权限组的防提权判定（LP 架构 C-1 升级版）。

非超管管理员受三重天花板约束：
1. 权重天花板：不可创建、修改、删除或分配 ``weight >= operator_max_weight`` 的权限组，
   也不可操作 ``target_max_weight >= operator_max_weight`` 的账户；
2. 有效权限子集天花板：不可授予 ``*`` 或任何展开后超出操作者自身有效权限集合的节点、通配符或权限组；
3. 防自我提权：不可修改自身直授节点、自身所属组或自身继承链上的任何权限组。
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from datetime import datetime, timezone as dt_timezone
import heapq
import time

from django.utils import timezone

from src.apps.auth.service import (
    get_active_permission_codes,
    get_permission_snapshot,
    get_permissions,
)
from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.permission_manager.engine.compiler import compile_group_snapshot, compile_user_snapshot
from src.apps.permission_manager.engine.matcher import (
    expand_node_against_catalog,
    is_wildcard_node,
    merge_contexts,
)
from src.apps.permission_manager.engine.resolver import (
    resolve_effective_codes,
    resolve_permission,
    resolve_permission_in_contexts,
)
from src.apps.permission_manager.engine.types import UserPermissionSnapshot

#: 防提权比对时最多评估的操作上下文数量（超限时 fail-closed 拒绝）。
MAX_GUARD_CONTEXTS = 256
#: 防提权时间边界采样上限（超限时 fail-closed 拒绝）。
MAX_GUARD_EXPIRY_POINTS = 32


def _is_superuser(user) -> bool:
    """检查用户是否具备超级管理员身份。

    Args:
        user: 待检查的用户模型实例。

    Returns:
        授权服务判定该用户为超级管理员时返回 True。
    """
    return authz.is_superuser(user)


def operator_max_weight(operator) -> int:
    """返回操作者当前生效权限组中的最高权重。

    Args:
        operator: 操作者用户实例或 None。

    Returns:
        最高权限组权重；操作者为空或未落库时返回 0。
    """
    if operator is None or not getattr(operator, "id", None):
        return 0
    return get_permission_snapshot(operator.id).max_weight


def operator_inherits_group(operator, group_id: int | None) -> bool:
    """检查操作者是否直接属于或通过继承链依赖于指定权限组。

    包含自身无权限节点的空祖先组。

    Args:
        operator: 操作者用户实例。
        group_id: 目标权限组 ID 或 None。

    Returns:
        操作者直接拥有或继承了该权限组时返回 True。
    """
    if not group_id or operator is None or not getattr(operator, "id", None):
        return False
    snapshot = get_permission_snapshot(operator.id)
    gid = int(group_id)
    if gid in snapshot.group_ids or gid in snapshot.inherited_group_ids:
        return True
    return any(r.source_group_id == gid for r in snapshot.rules if r.source_type == "group")


def group_effective_permission_codes(group_id: int | None) -> set[str]:
    """计算权限组在全局上下文下允许的全部目录权限码。

    包含通过父组继承得到的权限。

    Args:
        group_id: 权限组 ID 或 None。

    Returns:
        允许的权限码集合；超管组返回 ``{"*"}``。
    """
    if not group_id:
        return set()
    snapshot = compile_group_snapshot(int(group_id))
    if snapshot.is_superuser:
        return {"*"}
    catalog = get_active_permission_codes()
    decisions = resolve_effective_codes(snapshot, catalog)
    allowed = {code for code, dec in decisions.items() if dec.allowed}
    if any(r.node == "*" and r.value and not r.contexts for r in snapshot.rules):
        allowed.add("*")
    return allowed


def role_permission_codes(role_id: int | None) -> set[str]:
    """返回角色的有效权限码集合（兼容别名）。

    Args:
        role_id: 角色对应的权限组 ID 或 None。

    Returns:
        该权限组在全局上下文下的有效权限码集合。
    """
    return group_effective_permission_codes(role_id)


def group_weight_exceeds_operator(operator, target_weight: int) -> bool:
    """检查目标权限组权重是否达到或超出操作者上限。

    Args:
        operator: 操作者用户实例。
        target_weight: 待评估的权限组权重。

    Returns:
        操作者非超管且 ``target_weight >= max_weight`` 时返回 True。
    """
    if _is_superuser(operator):
        return False
    return int(target_weight) >= operator_max_weight(operator)


def role_exceeds_operator(
    operator,
    role_id: int | None,
    *,
    assignments: Iterable[tuple[Mapping[str, str], datetime | None]] | None = None,
) -> bool:
    """判断权限组是否超出非超管操作者的权重或上下文权限天花板。

    Args:
        operator: 操作者用户实例。
        role_id: 目标权限组 ID 或 None。
        assignments: 可选的 ``(context_scope, expires_at)`` 可迭代对象，用于限定拟授予的成员关系或继承边。

    Returns:
        分配或继承该组会超出操作者权重或有效上下文权限上限时返回 True。
    """
    if _is_superuser(operator) or role_id is None:
        return False
    from src.apps.permission_manager.models import PermissionGroup

    group = PermissionGroup.objects.filter(id=role_id).only("id", "key", "weight", "builtin").first()
    if group is None:
        return False
    if group.key == "super_admin" or authz.is_group_superuser(group.id):
        return True
    if group.weight >= operator_max_weight(operator):
        return True
    limits = tuple(assignments) if assignments is not None else None

    def compile_target(at: datetime) -> UserPermissionSnapshot:
        """按拟授予关系的作用域与有效期投影目标组权限。

        Args:
            at: 用于评估规则与过期时间的时间戳。

        Returns:
            投影后的目标组 ``UserPermissionSnapshot``。
        """
        snapshot = compile_group_snapshot(group.id, now=at, use_cache=False)
        if limits is None:
            return snapshot
        rules = []
        for scope, expiry in limits:
            expiry_ts = expiry.timestamp() if expiry is not None else None
            if expiry_ts is not None and expiry_ts <= at.timestamp():
                continue
            for rule in snapshot.rules:
                merged = merge_contexts(rule.contexts, tuple(sorted(scope.items())))
                if merged is None:
                    continue
                combined_expiry = rule.expires_at_ts
                if expiry_ts is not None:
                    combined_expiry = min(combined_expiry, expiry_ts) if combined_expiry is not None else expiry_ts
                rules.append(replace(rule, contexts=merged, expires_at_ts=combined_expiry))
        return replace(snapshot, rules=tuple(rules), memberships=())

    group_snapshot = compile_target(timezone.now())
    return snapshot_exceeds_operator(
        operator,
        group_snapshot,
        compile_target_at=compile_target,
        compile_operator_at=lambda dt: compile_user_snapshot(operator.id, now=dt, use_cache=False),
    )


def target_exceeds_operator(operator, target) -> bool:
    """判断目标账户是否高于或超出当前非超管操作者。

    综合评估权限组权重以及全部上下文下的有效权限。

    Args:
        operator: 操作者用户实例。
        target: 目标用户实例或 None。

    Returns:
        目标账户超出操作者权限上限时返回 True。
    """
    if _is_superuser(operator) or target is None:
        return False
    if target.id == 1 or _is_superuser(target):
        return True
    op_snap = compile_user_snapshot(operator.id, use_cache=False)
    tgt_snap = compile_user_snapshot(target.id, use_cache=False)
    if tgt_snap.max_weight >= op_snap.max_weight and tgt_snap.max_weight > 0:
        return True
    return snapshot_exceeds_operator(
        operator,
        tgt_snap,
        compile_target_at=lambda dt: compile_user_snapshot(target.id, now=dt, use_cache=False),
        compile_operator_at=lambda dt: compile_user_snapshot(operator.id, now=dt, use_cache=False),
    )


def _collect_guard_scope_sets(
    operator_snapshot: UserPermissionSnapshot,
    target_snapshot: UserPermissionSnapshot,
    extra_contexts: Iterable[Mapping[str, str]],
) -> tuple[list[list[dict[str, str]]], bool]:
    """收集用于防提权比对的单上下文、兼容交集及并行多上下文作用域组。

    与运行时多上下文裁决对齐；生成数量达到 ``MAX_GUARD_CONTEXTS`` 时返回 ``truncated=True``。

    Args:
        operator_snapshot: 操作者编译后的权限快照。
        target_snapshot: 目标对象编译后的权限快照。
        extra_contexts: 调用方额外提供的上下文映射集合。

    Returns:
        ``(scope_sets, truncated)`` 元组。
    """
    single_tuples: list[tuple[tuple[str, str], ...]] = [()]
    seen_single: set[tuple[tuple[str, str], ...]] = {()}
    scope_sets: list[list[dict[str, str]]] = [[{}]]
    seen_sets: set[tuple[tuple[tuple[str, str], ...], ...]] = {((),)}

    def _normalize(raw: Mapping[str, object] | None) -> tuple[tuple[str, str], ...]:
        """将上下文映射转换为按 key 排序的非空字符串二元组。

        Args:
            raw: 可选的上下文字典。

        Returns:
            规范化且排序后的 ``(key, value)`` 元组。
        """
        return tuple(
            sorted(
                (str(k), str(v))
                for k, v in dict(raw or {}).items()
                if str(k).strip() and v is not None
            )
        )

    def _add_single(ctx: tuple[tuple[str, str], ...]) -> bool:
        """在未超限且未出现时追加单上下文作用域。

        Args:
            ctx: 规范化后的单上下文元组。

        Returns:
            继续添加将超出 ``MAX_GUARD_CONTEXTS`` 时返回 True。
        """
        if ctx not in seen_single:
            seen_single.add(ctx)
            single_tuples.append(ctx)
        key = (ctx,)
        if key in seen_sets:
            return False
        if len(scope_sets) >= MAX_GUARD_CONTEXTS:
            return True
        seen_sets.add(key)
        scope_sets.append([dict(ctx)])
        return False

    def _add_multi(ctxs: list[tuple[tuple[str, str], ...]]) -> bool:
        """在未超限且未出现时追加并行多上下文作用域组。

        Args:
            ctxs: 规范化后的上下文元组列表。

        Returns:
            继续添加将超出 ``MAX_GUARD_CONTEXTS`` 时返回 True。
        """
        key = tuple(sorted(set(ctxs)))
        if not key or key in seen_sets:
            return False
        if len(scope_sets) >= MAX_GUARD_CONTEXTS:
            return True
        seen_sets.add(key)
        scope_sets.append([dict(c) for c in key])
        return False

    target_nonempty: list[tuple[tuple[str, str], ...]] = []
    for rule in target_snapshot.rules:
        norm = _normalize(dict(rule.contexts or ()))
        if norm and norm not in target_nonempty:
            target_nonempty.append(norm)
        if _add_single(norm):
            return scope_sets, True
    for extra in extra_contexts or ():
        norm = _normalize(extra)
        if norm and norm not in target_nonempty:
            target_nonempty.append(norm)
        if _add_single(norm):
            return scope_sets, True
    op_nonempty: list[tuple[tuple[str, str], ...]] = []
    for op_rule in operator_snapshot.rules:
        norm = _normalize(dict(op_rule.contexts or ()))
        if norm and norm not in op_nonempty:
            op_nonempty.append(norm)
        if _add_single(norm):
            return scope_sets, True

    # 兼容交集与并行多作用域组合（例如一个节点同属两个无法合并的 node_group）。
    seed_tuples = list(single_tuples)
    for t_ctx in seed_tuples:
        for o_ctx in op_nonempty:
            merged = merge_contexts(t_ctx, o_ctx)
            if merged is not None and _add_single(merged):
                return scope_sets, True
    for t_ctx in target_nonempty:
        for o_ctx in op_nonempty:
            if t_ctx != o_ctx and _add_multi([t_ctx, o_ctx]):
                return scope_sets, True
    for i, a_ctx in enumerate(target_nonempty):
        for b_ctx in target_nonempty[i + 1 :]:
            if _add_multi([a_ctx, b_ctx]):
                return scope_sets, True

    return scope_sets, False


def _push_future_expiries(
    snapshot: UserPermissionSnapshot,
    *,
    floor_ts: float,
    heap: list[float],
    seen: set[float],
    max_exp_ts: float | None = None,
) -> bool:
    """将快照中未来的规则与成员到期时间戳压入最小堆。

    仅收集严格晚于 ``floor_ts``（且在提供 ``max_exp_ts`` 时严格早于该值）的时间点。

    Args:
        snapshot: 待扫描的权限快照。
        floor_ts: 开区间下界时间戳。
        heap: 存储待检查时间戳的最小堆。
        seen: 已入队时间戳集合。
        max_exp_ts: 可选的开区间上界时间戳。

    Returns:
        去重后的到期时间点数量超过 ``MAX_GUARD_EXPIRY_POINTS`` 时返回 True。
    """
    for rule in snapshot.rules:
        if rule.expires_at_ts is None:
            continue
        exp = float(rule.expires_at_ts)
        if exp > floor_ts and (max_exp_ts is None or exp < max_exp_ts) and exp not in seen:
            seen.add(exp)
            heapq.heappush(heap, exp)
            if len(seen) > MAX_GUARD_EXPIRY_POINTS + 1:
                return True
    for m in snapshot.memberships:
        if m.expires_at_ts is None:
            continue
        exp = float(m.expires_at_ts)
        if exp > floor_ts and (max_exp_ts is None or exp < max_exp_ts) and exp not in seen:
            seen.add(exp)
            heapq.heappush(heap, exp)
            if len(seen) > MAX_GUARD_EXPIRY_POINTS + 1:
                return True
    return False


def snapshot_exceeds_operator(
    operator,
    target_snapshot: UserPermissionSnapshot | None,
    *,
    extra_contexts: Iterable[Mapping[str, str]] = (),
    compile_target_at: Callable[[datetime], UserPermissionSnapshot | None] | None = None,
    compile_operator_at: Callable[[datetime], UserPermissionSnapshot | None] | None = None,
) -> bool:
    """判断目标快照是否授予了操作者不具备的任何权限。

    在单/多上下文作用域及多段迭代未来到期时间点上执行校验，遇上限或未知通配符时 fail-closed。

    Args:
        operator: 操作者用户实例。
        target_snapshot: 待检查的目标权限快照或 None。
        extra_contexts: 纳入作用域采样的额外上下文映射。
        compile_target_at: 可选回调，用于按未来时间编译目标快照。
        compile_operator_at: 可选回调，用于按未来时间编译操作者快照。

    Returns:
        在任一被检查状态下目标快照超出操作者权限时返回 True。
    """
    if target_snapshot is None:
        return False
    if _is_superuser(operator):
        return False
    if target_snapshot.is_superuser:
        return True
    if not getattr(operator, "id", None):
        return True

    operator_snapshot = compile_user_snapshot(operator.id, use_cache=False)
    if operator_snapshot.is_superuser:
        return False
    now_ts = time.time()
    catalog_codes = [code for code in get_active_permission_codes() if code != "*"]

    def _has_unknown_wildcard(snap: UserPermissionSnapshot, ts: float) -> bool:
        """检测快照中是否存在生效的全局或未展开通配符允许规则。

        Args:
            snap: 待扫描的权限快照。
            ts: 用于跳过已过期规则的评估时间戳。

        Returns:
            存在 ``*`` 或无法匹配任何目录权限码的通配符时返回 True。
        """
        for rule in snap.rules:
            if not rule.value:
                continue
            if rule.expires_at_ts is not None and rule.expires_at_ts <= ts:
                continue
            if rule.node == "*":
                return True
            if is_wildcard_node(rule.node) and not expand_node_against_catalog(rule.node, catalog_codes):
                return True
        return False

    if _has_unknown_wildcard(target_snapshot, now_ts):
        return True

    heap: list[float] = [now_ts]
    seen_points: set[float] = {now_ts}
    checked_count = 0

    while heap:
        check_ts = heapq.heappop(heap)
        checked_count += 1
        if checked_count > MAX_GUARD_EXPIRY_POINTS + 1:
            return True

        if check_ts > now_ts:
            check_dt = datetime.fromtimestamp(check_ts, tz=dt_timezone.utc)
            op_at = compile_operator_at(check_dt) if compile_operator_at else compile_user_snapshot(operator.id, now=check_dt, use_cache=False)
            tgt_at = compile_target_at(check_dt) if compile_target_at else target_snapshot
            if tgt_at is None:
                continue
            if tgt_at.is_superuser or _has_unknown_wildcard(tgt_at, check_ts):
                return True
            if op_at is None:
                return True
            if op_at.is_superuser:
                continue
        else:
            op_at = operator_snapshot
            tgt_at = target_snapshot

        if _push_future_expiries(op_at, floor_ts=check_ts, heap=heap, seen=seen_points):
            return True
        if _push_future_expiries(tgt_at, floor_ts=check_ts, heap=heap, seen=seen_points):
            return True

        scope_sets, ctx_truncated = _collect_guard_scope_sets(op_at, tgt_at, extra_contexts)
        if ctx_truncated:
            return True

        for scopes in scope_sets:
            for code in catalog_codes:
                if not resolve_permission_in_contexts(tgt_at, code, scopes, now_ts=check_ts).allowed:
                    continue
                if not resolve_permission_in_contexts(op_at, code, scopes, now_ts=check_ts).allowed:
                    return True

        # 正向精确节点（可能不在权限目录内）：按单作用域、兼容交集及并行多作用域对比。
        op_nonempty_ctxs = list(dict.fromkeys(tuple(r.contexts or ()) for r in op_at.rules if r.contexts))
        for rule in tgt_at.rules:
            if not rule.value or is_wildcard_node(rule.node):
                continue
            if rule.expires_at_ts is not None and rule.expires_at_ts <= check_ts:
                continue
            base_ctx = tuple(rule.contexts or ())
            rule_scopes: list[list[dict[str, str]]] = [[dict(base_ctx)]]
            seen_rule_keys: set[tuple[tuple[tuple[str, str], ...], ...]] = {(base_ctx,)}
            for o_ctx in op_nonempty_ctxs:
                merged = merge_contexts(base_ctx, o_ctx)
                if merged is not None and (merged,) not in seen_rule_keys:
                    seen_rule_keys.add((merged,))
                    rule_scopes.append([dict(merged)])
                if base_ctx and base_ctx != o_ctx:
                    pair_key = tuple(sorted((base_ctx, o_ctx)))
                    if pair_key not in seen_rule_keys:
                        seen_rule_keys.add(pair_key)
                        rule_scopes.append([dict(base_ctx), dict(o_ctx)])
            if len(rule_scopes) > MAX_GUARD_CONTEXTS:
                return True
            for r_scopes in rule_scopes:
                if not resolve_permission_in_contexts(tgt_at, rule.node, r_scopes, now_ts=check_ts).allowed:
                    continue
                if not resolve_permission_in_contexts(op_at, rule.node, r_scopes, now_ts=check_ts).allowed:
                    return True
    return False


def requested_permission_codes(permissions: dict | list | tuple | set | None) -> set[str]:
    """从字典或可迭代输入中提取启用的权限码字符串集合。

    Args:
        permissions: 权限码到布尔标记的映射、权限码可迭代对象或 None。

    Returns:
        请求授予的权限码字符串集合。
    """
    if isinstance(permissions, dict):
        return {str(k) for k, v in permissions.items() if v}
    if isinstance(permissions, (list, tuple, set)):
        return {str(code) for code in permissions if code}
    return set()


def permission_set_exceeds_operator(operator, codes: set[str]) -> bool:
    """检查给定权限码集合是否超出操作者自身权限。

    Args:
        operator: 操作者用户实例。
        codes: 请求授予的权限码集合。

    Returns:
        操作者非超管且缺少任一请求权限码，或集合含 ``*``/``all`` 时返回 True。
    """
    if _is_superuser(operator):
        return False
    if "*" in codes or "all" in codes:
        return True
    operator_perms = set(get_permissions(operator.id))
    return bool(codes - operator_perms)


def nodes_exceed_operator(
    operator,
    nodes: Iterable[Mapping[str, object]],
    *,
    default_contexts: Mapping[str, str] | None = None,
) -> bool:
    """校验待授予的 LP 权限节点集合是否超出非超管操作者上限。

    校验规则：
    - 非超管严禁授予全局通配符 ``*``；
    - 对每条 ``value=True`` 的节点（含子树与段级通配符），按活跃权限目录展开所有命中权限码，
      若操作者在对应上下文下缺少任一命中权限码则拒绝；
    - 对未命中任何目录项的未知通配符（无法证明未来安全边界），直接拒绝。

    Args:
        operator: 操作者用户实例。
        nodes: 权限节点字典可迭代对象。
        default_contexts: 节点缺少 ``contexts`` 字段时的默认上下文映射。

    Returns:
        任一拟授予节点超出操作者有效权限时返回 True。
    """
    if _is_superuser(operator):
        return False
    catalog = [c for c in get_active_permission_codes() if c != "*"]
    op_snapshot = compile_user_snapshot(operator.id, use_cache=False)
    now_dt = timezone.now()
    now_ts = now_dt.timestamp()

    for item in nodes:
        if not bool(item.get("value", True)):
            continue
        item_exp = item.get("expires_at") or item.get("expiresAt")
        item_exp_ts: float | None = None
        if isinstance(item_exp, datetime):
            if timezone.is_naive(item_exp):
                item_exp = timezone.make_aware(item_exp, timezone.get_current_timezone())
            item_exp_ts = item_exp.timestamp()
            if item_exp_ts <= now_ts:
                # 历史已过期节点不再授予任何新权限。
                continue

        node = str(item.get("node") or "").strip()
        if not node:
            continue
        if node == "*":
            return True
        ctx = item.get("contexts") if isinstance(item.get("contexts"), Mapping) else (default_contexts or {})
        base_ctx_tuple = tuple(sorted((str(k), str(v)) for k, v in ctx.items() if str(k).strip() and v is not None))
        expanded = expand_node_against_catalog(node, catalog) if "*" in node.split(".") else [node]
        if "*" in node.split(".") and not expanded:
            return True

        op_heap: list[float] = [now_ts]
        op_seen: set[float] = {now_ts}
        op_checked = 0
        while op_heap:
            check_ts = heapq.heappop(op_heap)
            op_checked += 1
            if op_checked > MAX_GUARD_EXPIRY_POINTS + 1:
                return True
            op_at = (
                compile_user_snapshot(
                    operator.id,
                    now=datetime.fromtimestamp(check_ts, tz=dt_timezone.utc),
                    use_cache=False,
                )
                if check_ts > now_ts
                else op_snapshot
            )
            if op_at.is_superuser:
                continue
            if _push_future_expiries(
                op_at,
                floor_ts=check_ts,
                heap=op_heap,
                seen=op_seen,
                max_exp_ts=item_exp_ts,
            ):
                return True
            op_nonempty_ctxs = list(dict.fromkeys(tuple(r.contexts or ()) for r in op_at.rules if r.contexts))
            check_scopes: list[list[dict[str, str]]] = [[dict(base_ctx_tuple)]]
            seen_node_keys: set[tuple[tuple[tuple[str, str], ...], ...]] = {(base_ctx_tuple,)}
            for o_ctx in op_nonempty_ctxs:
                merged = merge_contexts(base_ctx_tuple, o_ctx)
                if merged is not None and (merged,) not in seen_node_keys:
                    seen_node_keys.add((merged,))
                    check_scopes.append([dict(merged)])
                if base_ctx_tuple and base_ctx_tuple != o_ctx:
                    pair_key = tuple(sorted((base_ctx_tuple, o_ctx)))
                    if pair_key not in seen_node_keys:
                        seen_node_keys.add(pair_key)
                        check_scopes.append([dict(base_ctx_tuple), dict(o_ctx)])
            if len(check_scopes) > MAX_GUARD_CONTEXTS:
                return True
            for scopes in check_scopes:
                for code in expanded:
                    if not resolve_permission_in_contexts(op_at, code, scopes, now_ts=check_ts).allowed:
                        return True
    return False
