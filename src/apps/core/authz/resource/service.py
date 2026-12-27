"""资源作用域授权统一权威门面（ResourceAuthzService）。"""
from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from typing import Any
from uuid import UUID

from django.db.models import Q, QuerySet

from src.apps.core.authz.resource.cache import (
    get_cached_user_grants,
    get_resource_authz_epoch,
    set_cached_user_grants,
)
from src.apps.core.authz.resource.evaluator import (
    _best_pattern_match,
    evaluate_resource_permission,
)
from src.apps.core.authz.resource.queryset import (
    build_visible_groups_queryset,
    build_visible_nodes_queryset,
)
from src.apps.core.authz.resource.types import (
    CompiledGrant,
    ContextCondition,
    EffectiveResourcePermissions,
    MembershipScope,
    ResourceDecision,
    ScopedGroupBinding,
)
from src.apps.core.authz.service import AuthorizationDenied, default_authorization_service
from src.util.permissions import (
    PERM_CLUSTER_GROUP_VIEW_ALL,
    PERM_NODE_VIEW_ALL,
)


class ResourceAuthzService:
    """节点与集群资源作用域授权唯一权威门面。

    设计原则：
    - Global LP Engine 保持极轻量（负责全局角色组、功能入口、全局只读/管理员基线）；
    - ResourceGrant / ResourceRoleTemplate 独立建复合索引，承接所有节点/集群/标签级授权；
    - 列表页 SQL 索引下推分页；单资源 O(1) 裁决 + 短 TTL 缓存；
    - 显式拒绝优先，作用域优先级 ``node > node_group > node_tag > global``。
    """

    _MAX_MEMBERSHIP_STATES = 4096

    @staticmethod
    def _normalize_user_id(user: Any) -> int | None:
        """将用户对象归一化为整型 user_id，无法解析时返回 None。

        Args:
            user: 用户对象或任意可提取 id 的对象。

        Returns:
            整型用户 ID；user 为 None、无 id 属性或不可转整数时返回 None。
        """
        if user is None:
            return None
        uid = getattr(user, "id", None)
        if uid is None:
            return None
        try:
            return int(uid)
        except (TypeError, ValueError):
            return None

    def _get_principal(self, user: Any):
        """从用户对象构建授权主体（principal）。"""
        return default_authorization_service._principal_from_user(user)

    @staticmethod
    def _has_global_wildcard_admin(principal, scope_type: str) -> bool:
        """判断用户是否在全局 LP 中拥有对应资源族的通配管理权（如 admin 组的 node.* / cluster.*）。"""
        if principal.is_superuser:
            return True
        snapshot = getattr(principal, "permission_snapshot", None)
        if snapshot is None:
            return False
        prefixes = ("node.*", "*") if scope_type == "node" else ("cluster.*", "*")
        for rule in snapshot.rules:
            if rule.contexts:
                continue
            if rule.value and rule.node in prefixes:
                return True
        return False

    @staticmethod
    def _load_role_patterns() -> dict[str, tuple[str, ...]]:
        """加载全部资源角色模板的展开权限码（含声明了 default_resource_roles 的已启用插件权限）。"""
        from src.apps.permission_manager.models import PermissionCode, ResourceRoleTemplate

        templates = list(ResourceRoleTemplate.objects.all())
        plugin_hooks_by_role: dict[str, list[str]] = {}
        for row in PermissionCode.objects.filter(active=True).values("code", "default_resource_roles"):
            roles = row.get("default_resource_roles") or ()
            if not isinstance(roles, (list, tuple)):
                continue
            code = str(row["code"] or "").strip()
            if not code:
                continue
            for rk in roles:
                rkey = str(rk or "").strip()
                if rkey:
                    plugin_hooks_by_role.setdefault(rkey, []).append(code)

        result: dict[str, tuple[str, ...]] = {}
        for tpl in templates:
            codes: list[str] = []
            for raw in (tpl.permission_codes or ()):
                c = str(raw or "").strip()
                if c:
                    codes.append(c)
            if tpl.include_plugin_role_hooks:
                codes.extend(plugin_hooks_by_role.get(tpl.key, ()))
            # 去重保持顺序
            result[tpl.key] = tuple(dict.fromkeys(codes))
        return result

    @staticmethod
    def _load_user_grants(user_id: int, group_ids: Sequence[int]) -> tuple[CompiledGrant, ...]:
        """按主体索引加载用户及其继承权限组的全部 ResourceGrant（固定代次读+校验写入防 R09/R10）。"""
        sorted_gids = tuple(sorted({int(g) for g in group_ids}))
        group_sig = ",".join(str(g) for g in sorted_gids)
        read_epoch = get_resource_authz_epoch()
        cached = get_cached_user_grants(user_id, group_sig, epoch=read_epoch)
        if cached is not None:
            return cached

        from src.apps.permission_manager.models import ResourceGrant

        q = Q(principal_type="user", principal_id=user_id)
        if sorted_gids:
            q |= Q(principal_type="permission_group", principal_id__in=list(sorted_gids))

        rows = (
            ResourceGrant.objects.filter(q)
            .select_related("role_template")
            .only(
                "id",
                "principal_type",
                "principal_id",
                "scope_type",
                "scope_id",
                "effect",
                "permission_codes",
                "schedule_enabled",
                "weekdays",
                "start_time",
                "end_time",
                "expires_at",
                "note",
                "role_template__key",
                "role_template__scope_kind",
                "role_template__implied_node_role_key",
            )
        )
        compiled: list[CompiledGrant] = []
        for row in rows:
            tpl = row.role_template
            compiled.append(
                CompiledGrant(
                    grant_id=str(row.id),
                    principal_type=row.principal_type,
                    principal_id=int(row.principal_id),
                    scope_type=row.scope_type,
                    scope_id=str(row.scope_id),
                    effect=row.effect,
                    role_template_key=tpl.key if tpl else "",
                    role_scope_kind=tpl.scope_kind if tpl else "",
                    implied_node_role_key=tpl.implied_node_role_key if tpl else "",
                    permission_codes=tuple(str(c).strip() for c in (row.permission_codes or ()) if str(c).strip()),
                    schedule_enabled=bool(row.schedule_enabled),
                    weekdays=int(row.weekdays),
                    start_time=row.start_time,
                    end_time=row.end_time,
                    expires_at_ts=row.expires_at.timestamp() if row.expires_at else None,
                    note=str(row.note or ""),
                )
            )
        frozen = tuple(compiled)
        set_cached_user_grants(user_id, frozen, group_sig, read_epoch=read_epoch)
        return frozen

    @staticmethod
    def _resolve_membership_scope(principal, *, now: datetime | None = None) -> MembershipScope:
        """解析用户当前生效的权限组、继承祖先与各组的上下文条件。

        以 ``(权限组, 合并后上下文)`` 为状态做 BFS，继承边的上下文与成员关系上下文
        按 :func:`merge_contexts` 合并；不兼容（同键不同值）的路径直接舍弃，
        因此列表过滤与单点裁决共享同一套上下文传播语义。
        """
        import time as _time

        from src.apps.permission_manager.engine.matcher import merge_contexts
        from src.apps.permission_manager.models import GroupInheritance, PermissionGroup

        snapshot = getattr(principal, "permission_snapshot", None)
        if snapshot is None:
            return MembershipScope()

        now_ts = now.timestamp() if now is not None else _time.time()
        states: set[tuple[int, ContextCondition]] = set()
        frontier: list[tuple[int, ContextCondition]] = []
        for membership in snapshot.memberships:
            if membership.expires_at_ts is not None and membership.expires_at_ts <= now_ts:
                continue
            state = (int(membership.group_id), tuple(sorted(membership.contexts)))
            if state in states:
                continue
            states.add(state)
            frontier.append(state)
        if not states:
            return MembershipScope()

        edges_by_child: dict[int, list[tuple[int, ContextCondition]]] = {}
        for edge in GroupInheritance.objects.filter(parent__disable=False, child__disable=False).values(
            "child_id", "parent_id", "contexts", "expires_at"
        ):
            expires_at = edge.get("expires_at")
            if expires_at is not None and expires_at.timestamp() <= now_ts:
                continue
            edge_contexts = tuple(sorted((str(k), str(v)) for k, v in (edge.get("contexts") or {}).items()))
            edges_by_child.setdefault(int(edge["child_id"]), []).append((int(edge["parent_id"]), edge_contexts))

        while frontier and len(states) < ResourceAuthzService._MAX_MEMBERSHIP_STATES:
            group_id, contexts = frontier.pop()
            for parent_id, edge_contexts in edges_by_child.get(group_id, ()):
                merged = merge_contexts(contexts, edge_contexts)
                if merged is None:
                    continue
                state = (parent_id, merged)
                if state in states:
                    continue
                states.add(state)
                frontier.append(state)

        grouped: dict[ContextCondition, set[int]] = {}
        for group_id, contexts in states:
            grouped.setdefault(contexts, set()).add(group_id)

        weights = {
            int(gid): int(weight)
            for gid, weight in PermissionGroup.objects.filter(
                id__in={gid for gid, _ in states}, disable=False
            ).values_list("id", "weight")
        }
        bindings: list[ScopedGroupBinding] = []
        for contexts in sorted(grouped):
            group_ids = frozenset(gid for gid in grouped[contexts] if gid in weights)
            if group_ids:
                bindings.append(ScopedGroupBinding(contexts=contexts, group_ids=group_ids))
        return MembershipScope(
            group_ids=tuple(sorted(weights)),
            group_weights=weights,
            bindings=tuple(bindings),
        )

    @staticmethod
    def _resolve_active_group_ids_and_weights(
        principal,
        *,
        target_contexts: Sequence[dict[str, str]] | None = None,
        now: datetime | None = None,
    ) -> tuple[tuple[int, ...], dict[int, int]]:
        """解析在给定目标上下文中生效的权限组及其继承祖先真实权重。"""
        scope = ResourceAuthzService._resolve_membership_scope(principal, now=now)
        if not scope.bindings:
            return (), {}
        active = scope.group_ids_for(list(target_contexts) if target_contexts else [{}])
        return active, {gid: int(scope.group_weights.get(gid, 0)) for gid in active}

    @staticmethod
    def _grant_applies_to_principal(grant: CompiledGrant, active_group_ids: frozenset[int]) -> bool:
        """判断授权主体在当前目标上下文下是否对该用户生效。"""
        if grant.principal_type == "user":
            return True
        return int(grant.principal_id) in active_group_ids

    @staticmethod
    def _load_node_context(node_uuid: str) -> tuple[int | None, set[str], set[str], set[int]] | None:
        """返回 (creator_id, group_id_strs, tag_id_strs, group_leader_ids)；节点不存在返回 None。"""
        from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution
        from src.apps.node_manager.models import Node

        node_row = Node.objects.filter(uuid=node_uuid).values("uuid", "creator_id").first()
        if node_row is None:
            return None

        creator_id = node_row["creator_id"]
        group_ids: set[str] = set()
        leader_ids: set[int] = set()

        for gid, lid in NodeGroupMembership.objects.filter(node_id=node_uuid).values_list("group_id", "group__leader_id"):
            group_ids.add(str(gid))
            if lid is not None:
                leader_ids.add(int(lid))
        for gid, lid in NodeGroupResolution.objects.filter(node_id=node_uuid).values_list("group_id", "group__leader_id"):
            group_ids.add(str(gid))
            if lid is not None:
                leader_ids.add(int(lid))

        tag_ids = {
            str(tid)
            for tid in Node.tags.through.objects.filter(node_id=node_uuid).values_list("node_tag_id", flat=True)
        }
        return creator_id, group_ids, tag_ids, leader_ids

    # ------------------------------------------------------------------
    # 单资源裁决与溯源
    # ------------------------------------------------------------------

    def resolve_node_permission(
        self,
        user: Any,
        node_uuid: str | UUID,
        permission_code: str,
        *,
        now: datetime | None = None,
    ) -> ResourceDecision:
        """对单个节点执行资源作用域授权裁决。

        Args:
            user: 目标用户。
            node_uuid: 节点 UUID。
            permission_code: 待裁决的权限码。
            now: 判定时间，缺省取当前时间。

        Returns:
            授权裁决结果，含 allowed 与命中的原因 trace。
        """
        clean_uuid = str(node_uuid or "").strip()
        clean_code = str(permission_code or "").strip()
        user_id = self._normalize_user_id(user)
        if user_id is None or not clean_uuid:
            return ResourceDecision(False, clean_code, "node", clean_uuid, "disabled")

        principal = self._get_principal(user)
        if principal.is_disabled:
            return ResourceDecision(False, clean_code, "node", clean_uuid, "disabled")
        if principal.is_superuser:
            return ResourceDecision(True, clean_code, "node", clean_uuid, "super_admin")

        node_ctx = self._load_node_context(clean_uuid)
        if node_ctx is None:
            return ResourceDecision(False, clean_code, "node", clean_uuid, "default_deny")

        creator_id, group_id_strs, tag_id_strs, leader_ids = node_ctx
        node_target_ctxs = [{"node": clean_uuid}] + [{"node": clean_uuid, "node_group": g} for g in group_id_strs]
        active_gids, group_weights = self._resolve_active_group_ids_and_weights(
            principal, target_contexts=node_target_ctxs, now=now
        )
        active_gid_set = frozenset(active_gids)
        all_grants = self._load_user_grants(user_id, active_gids)
        relevant_grants = [
            g for g in all_grants
            if self._grant_applies_to_principal(g, active_gid_set)
            and (
                (g.scope_type == "node" and g.scope_id == clean_uuid)
                or (g.scope_type == "node_group" and g.scope_id in group_id_strs)
                or (g.scope_type == "node_tag" and g.scope_id in tag_id_strs)
            )
        ]

        role_patterns = self._load_role_patterns()
        owner_role_key = "node_admin" if (creator_id == user_id or user_id in leader_ids) else ""

        return evaluate_resource_permission(
            permission_code=clean_code,
            target_scope_type="node",
            target_scope_id=clean_uuid,
            grants=relevant_grants,
            role_patterns_by_key=role_patterns,
            group_weights=group_weights,
            is_disabled=False,
            is_superuser=False,
            owner_role_key=owner_role_key,
            global_lp_allowed=principal.has_permission(clean_code),
            global_lp_view_all=principal.has_permission(PERM_NODE_VIEW_ALL),
            global_lp_wildcard_admin=self._has_global_wildcard_admin(principal, "node"),
            now=now,
        )

    def resolve_group_permission(
        self,
        user: Any,
        group_id: int | str,
        permission_code: str,
        *,
        now: datetime | None = None,
    ) -> ResourceDecision:
        """对单个节点组（集群）执行资源作用域授权裁决。

        Args:
            user: 目标用户。
            group_id: 节点组 ID。
            permission_code: 待裁决的权限码。
            now: 判定时间，缺省取当前时间。

        Returns:
            授权裁决结果，含 allowed 与命中的原因 trace。
        """
        clean_gid = str(group_id or "").strip()
        clean_code = str(permission_code or "").strip()
        user_id = self._normalize_user_id(user)
        if user_id is None or not clean_gid:
            return ResourceDecision(False, clean_code, "node_group", clean_gid, "disabled")

        principal = self._get_principal(user)
        if principal.is_disabled:
            return ResourceDecision(False, clean_code, "node_group", clean_gid, "disabled")
        if principal.is_superuser:
            return ResourceDecision(True, clean_code, "node_group", clean_gid, "super_admin")

        from src.apps.group.manager.models import Node_Group

        try:
            gid_int = int(clean_gid)
        except (TypeError, ValueError):
            return ResourceDecision(False, clean_code, "node_group", clean_gid, "default_deny")

        group_row = Node_Group.objects.filter(id=gid_int).values("id", "leader_id").first()
        if group_row is None:
            return ResourceDecision(False, clean_code, "node_group", clean_gid, "default_deny")

        active_gids, group_weights = self._resolve_active_group_ids_and_weights(
            principal, target_contexts=[{"node_group": clean_gid}], now=now
        )
        active_gid_set = frozenset(active_gids)
        all_grants = self._load_user_grants(user_id, active_gids)
        relevant_grants = [
            g for g in all_grants
            if self._grant_applies_to_principal(g, active_gid_set)
            and g.scope_type == "node_group"
            and g.scope_id == clean_gid
        ]
        role_patterns = self._load_role_patterns()
        owner_role_key = "cluster_admin" if group_row["leader_id"] == user_id else ""

        return evaluate_resource_permission(
            permission_code=clean_code,
            target_scope_type="node_group",
            target_scope_id=clean_gid,
            grants=relevant_grants,
            role_patterns_by_key=role_patterns,
            group_weights=group_weights,
            is_disabled=False,
            is_superuser=False,
            owner_role_key=owner_role_key,
            global_lp_allowed=principal.has_permission(clean_code),
            global_lp_view_all=principal.has_permission(PERM_CLUSTER_GROUP_VIEW_ALL),
            global_lp_wildcard_admin=self._has_global_wildcard_admin(principal, "node_group"),
            now=now,
        )

    # ------------------------------------------------------------------
    # 快捷布尔与断言门面
    # ------------------------------------------------------------------

    def can_node(self, user: Any, node_uuid: str | UUID, permission_code: str) -> bool:
        """快捷判断：用户是否对节点拥有指定权限。"""
        return self.resolve_node_permission(user, node_uuid, permission_code).allowed

    def require_node(self, user: Any, node_uuid: str | UUID, permission_code: str) -> ResourceDecision:
        """断言用户对节点拥有指定权限，否则抛 AuthorizationDenied。

        Raises:
            AuthorizationDenied: 节点权限裁决不通过。
        """
        decision = self.resolve_node_permission(user, node_uuid, permission_code)
        if not decision.allowed:
            raise AuthorizationDenied(f"node_permission_denied:{permission_code}")
        return decision

    def can_group(self, user: Any, group_id: int | str, permission_code: str) -> bool:
        """快捷判断：用户是否对节点组拥有指定权限。"""
        return self.resolve_group_permission(user, group_id, permission_code).allowed

    def require_group(self, user: Any, group_id: int | str, permission_code: str) -> ResourceDecision:
        """断言用户对节点组拥有指定权限，否则抛 AuthorizationDenied。

        Raises:
            AuthorizationDenied: 节点组权限裁决不通过。
        """
        decision = self.resolve_group_permission(user, group_id, permission_code)
        if not decision.allowed:
            raise AuthorizationDenied(f"group_permission_denied:{permission_code}")
        return decision

    # ------------------------------------------------------------------
    # 海量节点/集群 SQL 索引下推过滤
    # ------------------------------------------------------------------

    def filter_nodes(
        self,
        user: Any,
        permission_code: str = "node.view",
        base_qs: QuerySet | None = None,
        *,
        now: datetime | None = None,
    ) -> QuerySet:
        """返回用户有权查看的节点 queryset（SQL 索引下推过滤）。

        Args:
            user: 目标用户。
            permission_code: 用于过滤的权限码。
            base_qs: 基础 queryset，缺省为全部节点。
            now: 判定时间，缺省取当前时间。

        Returns:
            过滤后的节点 queryset；用户禁用时为空集，超管不缩减。
        """
        from src.apps.node_manager.models import Node

        qs = base_qs if base_qs is not None else Node.objects.all()
        user_id = self._normalize_user_id(user)
        if user_id is None:
            return qs.none()

        principal = self._get_principal(user)
        if principal.is_disabled:
            return qs.none()
        if principal.is_superuser:
            return qs

        clean_code = str(permission_code or "node.view").strip()
        role_patterns = self._load_role_patterns()
        scope = self._resolve_membership_scope(principal, now=now)
        grants = self._load_user_grants(user_id, scope.group_ids)

        global_view_all = clean_code in ("node.view", "node.telemetry.read") and principal.has_permission(PERM_NODE_VIEW_ALL)
        global_wildcard = self._has_global_wildcard_admin(principal, "node") and principal.has_permission(clean_code)
        owner_allows = _best_pattern_match(role_patterns.get("node_admin", ()), clean_code) is not None

        return build_visible_nodes_queryset(
            base_qs=qs,
            user_id=user_id,
            permission_code=clean_code,
            grants=grants,
            role_patterns_by_key=role_patterns,
            group_weights=dict(scope.group_weights),
            group_conditions=scope.conditions_by_group(),
            is_disabled=False,
            is_superuser=False,
            global_allow_all=(global_view_all or global_wildcard),
            owner_allows_code=owner_allows,
            now=now,
        )

    def filter_groups(
        self,
        user: Any,
        permission_code: str = "cluster.group.read",
        base_qs: QuerySet | None = None,
        *,
        now: datetime | None = None,
    ) -> QuerySet:
        """返回用户有权查看的节点组 queryset（SQL 索引下推过滤）。

        Args:
            user: 目标用户。
            permission_code: 用于过滤的权限码。
            base_qs: 基础 queryset，缺省为全部节点组。
            now: 判定时间，缺省取当前时间。

        Returns:
            过滤后的节点组 queryset；用户禁用时为空集，超管不缩减。
        """
        from src.apps.group.manager.models import Node_Group

        qs = base_qs if base_qs is not None else Node_Group.objects.all()
        user_id = self._normalize_user_id(user)
        if user_id is None:
            return qs.none()

        principal = self._get_principal(user)
        if principal.is_disabled:
            return qs.none()
        if principal.is_superuser:
            return qs

        clean_code = str(permission_code or "cluster.group.read").strip()
        role_patterns = self._load_role_patterns()
        scope = self._resolve_membership_scope(principal, now=now)
        grants = self._load_user_grants(user_id, scope.group_ids)

        global_view_all = clean_code == "cluster.group.read" and principal.has_permission(PERM_CLUSTER_GROUP_VIEW_ALL)
        global_wildcard = self._has_global_wildcard_admin(principal, "node_group") and principal.has_permission(clean_code)
        owner_allows = _best_pattern_match(role_patterns.get("cluster_admin", ()), clean_code) is not None

        return build_visible_groups_queryset(
            base_qs=qs,
            user_id=user_id,
            permission_code=clean_code,
            grants=grants,
            role_patterns_by_key=role_patterns,
            group_weights=dict(scope.group_weights),
            group_conditions=scope.conditions_by_group(),
            is_disabled=False,
            is_superuser=False,
            global_allow_all=(global_view_all or global_wildcard),
            owner_allows_code=owner_allows,
            now=now,
        )

    # ------------------------------------------------------------------
    # 按需计算有效权限（供前端列表页 / 节点控制页 / 集群详情页消费）
    # ------------------------------------------------------------------

    @staticmethod
    def _catalog_codes_for_scope(scope: str) -> list[str]:
        """列出权限目录中声明属于指定作用域的全部启用权限码。"""
        from src.apps.permission_manager.models import PermissionCode

        codes: list[str] = []
        for row in PermissionCode.objects.filter(active=True).values("code", "scopes"):
            scopes = row.get("scopes") or ()
            if scope in scopes:
                codes.append(str(row["code"]))
        return codes

    def effective_node_permissions(
        self,
        user: Any,
        node_uuid: str | UUID,
        *,
        codes: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> EffectiveResourcePermissions:
        """计算用户对单个节点的有效权限集合。

        Args:
            user: 目标用户。
            node_uuid: 节点 UUID。
            codes: 目标权限码集合，缺省取节点作用域全部目录码。
            now: 判定时间，缺省取当前时间。

        Returns:
            有效权限结果：允许集、显式拒绝集与是否全部放行。
        """
        clean_uuid = str(node_uuid or "").strip()
        target_codes = list(codes) if codes is not None else self._catalog_codes_for_scope("node")
        principal = self._get_principal(user)
        if principal.is_disabled:
            return EffectiveResourcePermissions("node", clean_uuid, False, (), tuple(target_codes))
        if principal.is_superuser:
            return EffectiveResourcePermissions("node", clean_uuid, True, tuple(target_codes), ())

        node_ctx = self._load_node_context(clean_uuid)
        if node_ctx is None:
            return EffectiveResourcePermissions("node", clean_uuid, False, (), tuple(target_codes))

        user_id = int(user.id)
        creator_id, group_id_strs, tag_id_strs, leader_ids = node_ctx
        node_target_ctxs = [{"node": clean_uuid}] + [{"node": clean_uuid, "node_group": g} for g in group_id_strs]
        scope = self._resolve_membership_scope(principal, now=now)
        active_gids = frozenset(scope.group_ids_for(node_target_ctxs))
        all_grants = self._load_user_grants(user_id, scope.group_ids)
        relevant_grants = [
            g for g in all_grants
            if self._grant_applies_to_principal(g, active_gids)
            and (
                (g.scope_type == "node" and g.scope_id == clean_uuid)
                or (g.scope_type == "node_group" and g.scope_id in group_id_strs)
                or (g.scope_type == "node_tag" and g.scope_id in tag_id_strs)
            )
        ]
        role_patterns = self._load_role_patterns()
        owner_role_key = "node_admin" if (creator_id == user_id or user_id in leader_ids) else ""
        group_weights = dict(scope.group_weights)
        global_view_all = principal.has_permission(PERM_NODE_VIEW_ALL)
        global_wildcard = self._has_global_wildcard_admin(principal, "node")

        allowed: list[str] = []
        denied: list[str] = []
        for code in target_codes:
            dec = evaluate_resource_permission(
                permission_code=code,
                target_scope_type="node",
                target_scope_id=clean_uuid,
                grants=relevant_grants,
                role_patterns_by_key=role_patterns,
                group_weights=group_weights,
                is_disabled=False,
                is_superuser=False,
                owner_role_key=owner_role_key,
                global_lp_allowed=principal.has_permission(code),
                global_lp_view_all=global_view_all,
                global_lp_wildcard_admin=global_wildcard,
                now=now,
            )
            if dec.allowed:
                allowed.append(code)
            elif dec.matched_trace and dec.matched_trace.effect == "deny":
                denied.append(code)
        return EffectiveResourcePermissions("node", clean_uuid, False, tuple(allowed), tuple(denied))

    def effective_group_permissions(
        self,
        user: Any,
        group_id: int | str,
        *,
        codes: Sequence[str] | None = None,
        now: datetime | None = None,
    ) -> EffectiveResourcePermissions:
        """计算用户对单个节点组的有效权限集合。

        Args:
            user: 目标用户。
            group_id: 节点组 ID。
            codes: 目标权限码集合，缺省取节点组作用域全部目录码。
            now: 判定时间，缺省取当前时间。

        Returns:
            有效权限结果：允许集、显式拒绝集与是否全部放行。
        """
        clean_gid = str(group_id or "").strip()
        target_codes = list(codes) if codes is not None else self._catalog_codes_for_scope("node_group")
        principal = self._get_principal(user)
        if principal.is_disabled:
            return EffectiveResourcePermissions("node_group", clean_gid, False, (), tuple(target_codes))
        if principal.is_superuser:
            return EffectiveResourcePermissions("node_group", clean_gid, True, tuple(target_codes), ())

        from src.apps.group.manager.models import Node_Group

        try:
            gid_int = int(clean_gid)
        except (TypeError, ValueError):
            return EffectiveResourcePermissions("node_group", clean_gid, False, (), tuple(target_codes))

        group_row = Node_Group.objects.filter(id=gid_int).values("id", "leader_id").first()
        if group_row is None:
            return EffectiveResourcePermissions("node_group", clean_gid, False, (), tuple(target_codes))

        user_id = int(user.id)
        scope = self._resolve_membership_scope(principal, now=now)
        active_gids = frozenset(scope.group_ids_for([{"node_group": clean_gid}]))
        all_grants = self._load_user_grants(user_id, scope.group_ids)
        relevant_grants = [
            g for g in all_grants
            if self._grant_applies_to_principal(g, active_gids)
            and g.scope_type == "node_group"
            and g.scope_id == clean_gid
        ]
        role_patterns = self._load_role_patterns()
        owner_role_key = "cluster_admin" if group_row["leader_id"] == user_id else ""
        group_weights = dict(scope.group_weights)
        global_view_all = principal.has_permission(PERM_CLUSTER_GROUP_VIEW_ALL)
        global_wildcard = self._has_global_wildcard_admin(principal, "node_group")

        allowed: list[str] = []
        denied: list[str] = []
        for code in target_codes:
            dec = evaluate_resource_permission(
                permission_code=code,
                target_scope_type="node_group",
                target_scope_id=clean_gid,
                grants=relevant_grants,
                role_patterns_by_key=role_patterns,
                group_weights=group_weights,
                is_disabled=False,
                is_superuser=False,
                owner_role_key=owner_role_key,
                global_lp_allowed=principal.has_permission(code),
                global_lp_view_all=global_view_all,
                global_lp_wildcard_admin=global_wildcard,
                now=now,
            )
            if dec.allowed:
                allowed.append(code)
            elif dec.matched_trace and dec.matched_trace.effect == "deny":
                denied.append(code)
        return EffectiveResourcePermissions("node_group", clean_gid, False, tuple(allowed), tuple(denied))

    def batch_effective_node_permissions(
        self,
        user: Any,
        node_uuids: Sequence[str | UUID],
        codes: Sequence[str],
        *,
        now: datetime | None = None,
    ) -> dict[str, list[str]]:
        """为列表页批量计算每个节点的摘要有效权限（固定少量 SQL，无 N+1）。"""
        uuid_strs = [str(u) for u in node_uuids if u]
        if not uuid_strs:
            return {}
        code_list = list(codes)
        principal = self._get_principal(user)
        if principal.is_disabled:
            return {u: [] for u in uuid_strs}
        if principal.is_superuser:
            return {u: list(code_list) for u in uuid_strs}

        from src.apps.group.manager.models import NodeGroupMembership, NodeGroupResolution
        from src.apps.node_manager.models import Node

        user_id = int(user.id)
        creator_map: dict[str, int | None] = {
            str(r["uuid"]): r["creator_id"]
            for r in Node.objects.filter(uuid__in=uuid_strs).values("uuid", "creator_id")
        }
        groups_by_node: dict[str, set[str]] = {u: set() for u in uuid_strs}
        leaders_by_node: dict[str, set[int]] = {u: set() for u in uuid_strs}
        for nid, gid, lid in NodeGroupMembership.objects.filter(node_id__in=uuid_strs).values_list(
            "node_id", "group_id", "group__leader_id"
        ):
            s = str(nid)
            groups_by_node.setdefault(s, set()).add(str(gid))
            if lid is not None:
                leaders_by_node.setdefault(s, set()).add(int(lid))
        for nid, gid, lid in NodeGroupResolution.objects.filter(node_id__in=uuid_strs).values_list(
            "node_id", "group_id", "group__leader_id"
        ):
            s = str(nid)
            groups_by_node.setdefault(s, set()).add(str(gid))
            if lid is not None:
                leaders_by_node.setdefault(s, set()).add(int(lid))

        tags_by_node: dict[str, set[str]] = {u: set() for u in uuid_strs}
        for nid, tid in Node.tags.through.objects.filter(node_id__in=uuid_strs).values_list("node_id", "node_tag_id"):
            tags_by_node.setdefault(str(nid), set()).add(str(tid))

        scope = self._resolve_membership_scope(principal, now=now)
        all_grants = self._load_user_grants(user_id, scope.group_ids)
        role_patterns = self._load_role_patterns()
        group_weights = dict(scope.group_weights)
        global_view_all = principal.has_permission(PERM_NODE_VIEW_ALL)
        global_wildcard = self._has_global_wildcard_admin(principal, "node")
        lp_allowed_map = {c: principal.has_permission(c) for c in code_list}

        result: dict[str, list[str]] = {}
        for u in uuid_strs:
            gset = groups_by_node.get(u, set())
            tset = tags_by_node.get(u, set())
            node_target_ctxs = [{"node": u}] + [{"node": u, "node_group": g} for g in gset]
            active_gids = frozenset(scope.group_ids_for(node_target_ctxs))
            relevant = [
                g for g in all_grants
                if self._grant_applies_to_principal(g, active_gids)
                and (
                    (g.scope_type == "node" and g.scope_id == u)
                    or (g.scope_type == "node_group" and g.scope_id in gset)
                    or (g.scope_type == "node_tag" and g.scope_id in tset)
                )
            ]
            owner_role = "node_admin" if (creator_map.get(u) == user_id or user_id in leaders_by_node.get(u, set())) else ""
            allowed_for_node: list[str] = []
            for code in code_list:
                dec = evaluate_resource_permission(
                    permission_code=code,
                    target_scope_type="node",
                    target_scope_id=u,
                    grants=relevant,
                    role_patterns_by_key=role_patterns,
                    group_weights=group_weights,
                    is_disabled=False,
                    is_superuser=False,
                    owner_role_key=owner_role,
                    global_lp_allowed=lp_allowed_map[code],
                    global_lp_view_all=global_view_all,
                    global_lp_wildcard_admin=global_wildcard,
                    now=now,
                )
                if dec.allowed:
                    allowed_for_node.append(code)
            result[u] = allowed_for_node
        return result


default_resource_authz_service = ResourceAuthzService()
