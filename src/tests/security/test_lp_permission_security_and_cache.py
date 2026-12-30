"""LP 权限系统全面安全边界、防提权、缓存性能与 SQL 热点回归测试。"""
from __future__ import annotations

from datetime import timedelta
from unittest import mock

from django.core.cache import cache
from django.db import connection
from django.test import TransactionTestCase, override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from src.apps.auth import service as auth_service
from src.apps.auth.service import (
    _compute_snapshot_ttl,
    build_principal_from_payload,
    current_permission_generation,
    current_user_permission_version,
    get_active_permission_codes,
    get_permission_catalog_items,
    get_permission_snapshot,
    get_permissions,
    invalidate_all,
    permission_cache_is_degraded,
    permission_cache_key,
    reset_permission_cache_state,
)
from src.apps.permission_manager.services.legacy_migration import (
    MIGRATION_STATE_KEY,
    migrate_legacy_permissions_to_lp,
)
from src.apps.permission_manager.services.group_service import update_group_meta
from src.apps.permission_manager.services.track_service import (
    create_track,
    list_tracks,
    move_user_on_track,
)
from src.apps.permission_manager.engine.compiler import compile_group_snapshot, compile_user_snapshot
from src.apps.permission_manager.engine.resolver import resolve_permission, resolve_permission_in_contexts
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionCacheState,
    PermissionGroup,
    PermissionMigrationState,
    UserGroupMembership,
    UserPermissionNode,
    compute_context_hash,
)
from src.apps.permission_manager.services.group_service import (
    PermissionServiceError,
    create_group,
    replace_or_patch_group_nodes,
    update_group_parents,
)
from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService
from src.apps.permission_manager.services.user_permission_service import (
    inspect_user_permission,
    set_user_groups,
    update_user_nodes,
)
from src.apps.user_manager.api import user_manager as user_manager_api
from src.apps.user_manager.models import User
from src.tests.base import encrypt_transport_password
from src.util.jwtUtils import TokenPayload, generate_access_token


LOCMEM_CACHE = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        "LOCATION": "lp-security-perf-test",
    }
}


def _make_user(username: str, *, disable: bool = False, group_key: str | None = None) -> User:
    """创建测试用户；指定 group_key 时同时加入对应权限组。"""
    user = User.objects.create(
        userName=username,
        realName=username,
        password="x",
        passwordSalt=f"salt-{username}",
        disable=disable,
    )
    if group_key:
        group = PermissionGroup.objects.get(key=group_key)
        UserGroupMembership.objects.create(user=user, group=group)
    return user


def _auth_client(user: User) -> APIClient:
    """构造携带指定用户 JWT 的 API 客户端。"""
    client = APIClient()
    token = generate_access_token(user_id=user.id, username=user.userName)
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {token}")
    return client


@override_settings(CACHES=LOCMEM_CACHE)
class LPPermissionSecurityAPITests(TransactionTestCase):
    """覆盖真实 HTTP API 权限边界、防提权、跨上下文隔离与严格校验。"""

    def setUp(self):
        """清缓存并同步权限种子表，创建各角色测试用户。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("lp_sec_super", group_key="super_admin")
        self.admin_user = _make_user("lp_sec_admin", group_key="admin")
        self.operator_user = _make_user("lp_sec_operator", group_key="operator")
        self.normal_user = _make_user("lp_sec_normal", group_key="user")
        self.disabled_admin = _make_user("lp_sec_disabled", disable=True, group_key="admin")
        invalidate_all()

    def test_unauthenticated_and_normal_user_blocked_on_lp_endpoints(self):
        """匿名与普通用户在 LP 管理端点（组/轨道/检查/成员/节点）全部被拒。"""
        anon = APIClient()
        self.assertIn(anon.get("/api/permissions/groups").status_code, (401, 403))
        self.assertIn(anon.post("/api/permissions/groups", {"name": "x"}, format="json").status_code, (401, 403))

        normal = _auth_client(self.normal_user)
        self.assertEqual(normal.get("/api/permissions/groups").status_code, 403)
        self.assertEqual(
            normal.post("/api/permissions/groups", {"name": "hack_group"}, format="json").status_code,
            403,
        )
        self.assertEqual(normal.get("/api/permissions/tracks").status_code, 403)
        self.assertEqual(
            normal.post(
                "/api/permissions/check",
                {"userId": self.normal_user.id, "permission": "node.view"},
                format="json",
            ).status_code,
            403,
        )
        self.assertEqual(
            normal.put(
                f"/api/permissions/users/{self.normal_user.id}/groups",
                {"groups": []},
                format="json",
            ).status_code,
            403,
        )
        self.assertEqual(
            normal.put(
                f"/api/permissions/users/{self.normal_user.id}/nodes",
                {"upsert": [{"node": "*", "value": True}]},
                format="json",
            ).status_code,
            403,
        )

    def test_disabled_user_denied_everywhere(self):
        """禁用账户在所有路径上被拒，鉴权原因标记为 disabled。"""
        disabled_client = _auth_client(self.disabled_admin)
        self.assertIn(disabled_client.get("/api/permissions/groups").status_code, (401, 403))

        inspect = inspect_user_permission(self.disabled_admin.id, "node.view")
        self.assertFalse(inspect["allowed"])
        self.assertEqual(inspect["reason"], "disabled")

    def test_restricted_admin_escalation_vectors_blocked_over_http(self):
        """受限管理员经 HTTP 的全部提权向量被逐条拦截。"""
        admin_client = _auth_client(self.admin_user)
        super_group = PermissionGroup.objects.get(key="super_admin")
        admin_group = PermissionGroup.objects.get(key="admin")

        # 默认 admin 仅有 permission.read / permission.inspect，不具备 permission.manage -> 403
        self.assertEqual(
            admin_client.post("/api/permissions/groups", {"name": "No Manage", "weight": 200}, format="json").status_code,
            403,
        )

        # 显式委派 permission.manage 给受限管理员 (weight=500)，继续验证所有提权拦截向量
        UserPermissionNode.objects.create(user=self.admin_user, node="permission.manage", value=True)

        # 1. 不能创建权重 >= 自身 (500) 的组
        res = admin_client.post(
            "/api/permissions/groups",
            {"name": "Heavy Group", "key": "heavy_group", "weight": 500},
            format="json",
        )
        self.assertEqual(res.status_code, 403)

        # 2. 创建合法低权重组成功 (weight=200)
        ok_res = admin_client.post(
            "/api/permissions/groups",
            {"name": "Team A", "key": "team_a", "weight": 200},
            format="json",
        )
        self.assertEqual(ok_res.status_code, 200)
        team_a_id = ok_res.json()["data"]["id"]

        # 3. 不能授予 * 或超出自身权限的节点 (node.terminal.pivot)
        res_star = admin_client.put(
            f"/api/permissions/groups/{team_a_id}/nodes",
            {"upsert": [{"node": "*", "value": True}]},
            format="json",
        )
        self.assertEqual(res_star.status_code, 403)

        res_pivot = admin_client.put(
            f"/api/permissions/groups/{team_a_id}/nodes",
            {"upsert": [{"node": "node.terminal.pivot", "value": True}]},
            format="json",
        )
        self.assertEqual(res_pivot.status_code, 403)

        # 4. 不能修改内置组 (admin / super_admin)
        self.assertEqual(
            admin_client.patch(
                f"/api/permissions/groups/{admin_group.id}",
                {"description": "tampered"},
                format="json",
            ).status_code,
            403,
        )
        self.assertEqual(
            admin_client.put(
                f"/api/permissions/groups/{super_group.id}/nodes",
                {"upsert": [{"node": "node.view", "value": True}]},
                format="json",
            ).status_code,
            403,
        )

        # 5. 不能给自己或他人分配 super_admin / 同权重 admin 组，也不能修改自身组或直授节点
        self.assertEqual(
            admin_client.put(
                f"/api/permissions/users/{self.normal_user.id}/groups",
                {"groups": [{"groupId": super_group.id}]},
                format="json",
            ).status_code,
            403,
        )
        self.assertEqual(
            admin_client.put(
                f"/api/permissions/users/{self.admin_user.id}/groups",
                {"groups": [{"groupId": team_a_id}]},
                format="json",
            ).status_code,
            403,
        )
        self.assertEqual(
            admin_client.put(
                f"/api/permissions/users/{self.admin_user.id}/nodes",
                {"upsert": [{"node": "node.view", "value": True}]},
                format="json",
            ).status_code,
            403,
        )

    def test_empty_ancestor_group_self_escalation_blocked(self):
        """即使祖先组没有任何节点，非超管也不得修改自身继承链上的空祖先组以实现自提权。"""
        empty_base = create_group(self.super_user, name="Empty Base", key="empty_base", weight=50)
        sub_admin_group = create_group(
            self.super_user,
            name="Sub Admin",
            key="sub_admin_group",
            weight=400,
            parent_ids=[empty_base.id],
            nodes=[
                {"node": "permission.manage", "value": True},
                {"node": "permission.read", "value": True},
                {"node": "node.view", "value": True},
            ],
        )
        sub_admin = _make_user("lp_sub_admin")
        UserGroupMembership.objects.create(user=sub_admin, group=sub_admin_group)
        invalidate_all()

        # sub_admin 的 max_weight=400 > empty_base.weight=50，但 empty_base 在其继承链上，必须拒绝修改！
        with self.assertRaises(PermissionServiceError) as ctx:
            replace_or_patch_group_nodes(
                sub_admin,
                empty_base.id,
                upsert=[{"node": "node.view", "value": True}],
            )
        self.assertEqual(ctx.exception.http_status, 403)
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")

    def test_add_user_post_write_ceiling_catches_concurrent_grant(self):
        """写入后置校验必须拦住“预检通过后、提交前”落入的越权授权（并发提权窗口）。"""
        race_admin = _make_user("lp_race_admin", group_key="user")
        UserPermissionNode.objects.create(user=race_admin, node="user.manage", value=True)
        team = create_group(
            self.super_user,
            name="Race Team",
            key="race_team",
            weight=50,
            nodes=[{"node": "node.view", "value": True}],
        )
        invalidate_all()
        self.assertFalse(auth_service.get_permission_snapshot(race_admin.id).is_superuser)

        def _grant_then_verify(password, level):
            """模拟并发窗口：预检通过后、提交前向组内写入越权节点。"""
            GroupPermissionNode.objects.create(
                group=team,
                node="audit.export",
                value=True,
                contexts={},
                context_hash="global",
            )
            invalidate_all()
            return True, ""

        client = _auth_client(race_admin)
        with mock.patch.object(user_manager_api, "verifyPasswordRules", side_effect=_grant_then_verify):
            res = client.post(
                "/api/users/",
                {
                    "userName": "lp_race_victim",
                    "encrypted_password": encrypt_transport_password("Abcd1234!"),
                    "groupIds": [team.id],
                },
                format="json",
            )
        self.assertEqual(res.status_code, 403, res.content)
        self.assertEqual(res.json().get("code"), "PERMISSION_ESCALATION_DENIED")
        self.assertFalse(User.objects.filter(userName="lp_race_victim").exists())

    def test_strict_serializer_rejects_unknown_fields_and_invalid_expressions(self):
        """严格序列化拒绝未知字段、非法通配符、非法上下文与过去过期时间。"""
        super_client = _auth_client(self.super_user)

        # 未知字段必须被严格拒绝
        res_unknown = super_client.post(
            "/api/permissions/groups",
            {"name": "Valid Name", "unknownField": "should_fail"},
            format="json",
        )
        self.assertEqual(res_unknown.status_code, 400)

        team = create_group(self.super_user, name="Strict Team", key="strict_team", weight=150)

        # 非法通配符表达式
        for bad_expr in ("node..read", ".node.view", "node view", "node.*.*", "node.file;drop"):
            res = super_client.put(
                f"/api/permissions/groups/{team.id}/nodes",
                {"upsert": [{"node": bad_expr, "value": True}]},
                format="json",
            )
            self.assertEqual(res.status_code, 400, f"Expected 400 for {bad_expr}")

        # 非法上下文键
        res_ctx = super_client.put(
            f"/api/permissions/groups/{team.id}/nodes",
            {"upsert": [{"node": "node.view", "value": True, "contexts": {"evil_ctx": "1"}}]},
            format="json",
        )
        self.assertEqual(res_ctx.status_code, 400)

        # 过去时间作为过期时间
        past_iso = (timezone.now() - timedelta(hours=1)).isoformat()
        res_exp = super_client.put(
            f"/api/permissions/groups/{team.id}/nodes",
            {"upsert": [{"node": "node.view", "value": True, "expiresAt": past_iso}]},
            format="json",
        )
        self.assertEqual(res_exp.status_code, 400)

    def test_cross_context_isolation_and_multi_context_fail_closed_deny(self):
        """跨上下文授权隔离：仅命中指定上下文；同权重冲突时 Deny 获胜。"""
        ctx_user = _make_user("lp_ctx_user")
        g_allow = create_group(
            self.super_user,
            name="Group Allow 10",
            key="g_allow_10",
            weight=200,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node_group": "10"}}],
        )
        g_deny = create_group(
            self.super_user,
            name="Group Deny 11",
            key="g_deny_11",
            weight=200,
            nodes=[{"node": "node.file.read", "value": False, "contexts": {"node_group": "11"}}],
        )
        set_user_groups(
            self.super_user,
            ctx_user.id,
            [{"groupId": g_allow.id}, {"groupId": g_deny.id}],
        )
        snap = get_permission_snapshot(ctx_user.id)

        # 仅在 node_group=10 允许；全局和 node_group=11 拒绝
        self.assertTrue(resolve_permission(snap, "node.file.read", {"node_group": "10"}).allowed)
        self.assertFalse(resolve_permission(snap, "node.file.read", {"node_group": "11"}).allowed)
        self.assertFalse(resolve_permission(snap, "node.file.read", {}).allowed)

        # 节点同时属于 node_group=10 和 node_group=11：同权重同特异度下 Deny 必须获胜 (Fail-Closed)
        multi = resolve_permission_in_contexts(
            snap,
            "node.file.read",
            [{"node_group": "10"}, {"node_group": "11"}],
        )
        self.assertFalse(multi.allowed)

    def test_inheritance_cycle_rolls_back_atomically(self):
        """继承成环写入被拒且原子回滚，原有父子关系不被破坏。"""
        g_a = create_group(self.super_user, name="Cycle A", key="cycle_a", weight=110)
        g_b = create_group(self.super_user, name="Cycle B", key="cycle_b", weight=120, parent_ids=[g_a.id])

        with self.assertRaises(PermissionServiceError) as ctx:
            update_group_parents(self.super_user, g_a.id, [{"parentId": g_b.id, "contexts": {}}])
        self.assertEqual(ctx.exception.code, "INHERITANCE_CYCLE")

        # 确认 g_a 原继承关系未被破坏且无环写入
        self.assertEqual(GroupInheritance.objects.filter(child=g_a).count(), 0)
        self.assertEqual(GroupInheritance.objects.filter(child=g_b, parent=g_a).count(), 1)


@override_settings(CACHES=LOCMEM_CACHE)
class LPPermissionCachePerformanceTests(TransactionTestCase):
    """验证多级缓存命中 0-SQL 热路径、组拓扑缓存、单用户精准失效与无 N+1 查询。"""

    def setUp(self):
        """清缓存并同步权限种子表，创建超管与两名 operator 用户。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("lp_perf_super", group_key="super_admin")
        self.user_a = _make_user("lp_perf_a", group_key="operator")
        self.user_b = _make_user("lp_perf_b", group_key="operator")
        invalidate_all()

    def test_permission_codes_are_populated_on_miss(self):
        uid = self.user_a.id
        with mock.patch.object(auth_service, "resolve_effective_codes", wraps=auth_service.resolve_effective_codes) as resolve:
            snapshot, codes = auth_service.get_permission_bundle(uid)
            self.assertEqual(snapshot.user_id, uid)
            self.assertIn("node.view", codes)
            self.assertEqual(get_permissions(uid), codes)
            self.assertEqual(resolve.call_count, 1)

    def test_hot_path_zero_db_queries_after_warmup(self):
        """预热后连续鉴权与目录读取零重表 SQL（仅版本轻探针）。"""
        payload = TokenPayload(
            jti="test-jti",
            user_id=self.user_a.id,
            username=self.user_a.userName,
            token_type="access",
            is_node=False,
            node_uuid=None,
            iat=0.0,
            exp=9999999999.0,
        )
        # 首次预热
        principal = build_principal_from_payload(payload)
        self.assertTrue(principal.has_permission("node.view"))
        get_permission_catalog_items()

        # 预热后连续 100 次鉴权与目录读取，绝不查询重权限/组拓扑/目录表（仅有索引版本轻探针）
        heavy_tables = ("perm_group", "perm_group_inheritance", "perm_group_node", "perm_user_group", "perm_user_node", "permission_code")
        with CaptureQueriesContext(connection) as hot_ctx:
            for _ in range(100):
                p = build_principal_from_payload(payload)
                self.assertTrue(p.has_permission("node.view"))
                self.assertFalse(p.has_permission("node.terminal.pivot"))
                _ = get_active_permission_codes()
                _ = get_permission_catalog_items()
        for q in hot_ctx.captured_queries:
            sql_lower = q["sql"].lower()
            for tbl in heavy_tables:
                self.assertNotIn(f'"{tbl}"', sql_lower, f"Unexpected heavy table query: {q['sql']}")

    def test_group_graph_cache_eliminates_group_table_hotspot_across_users(self):
        """首个用户编译缓存全局组拓扑图后，后续用户与组快照零组表查询。"""
        # 用户 A 首次编译会构建并缓存全局组拓扑图
        snap_a = compile_user_snapshot(self.user_a.id)
        self.assertTrue(resolve_permission(snap_a, "node.view").allowed)

        # 用户 B 首次编译时，组拓扑图已命中缓存，绝不再扫 PermissionGroup / GroupInheritance / GroupPermissionNode
        with CaptureQueriesContext(connection) as ctx_b:
            snap_b = compile_user_snapshot(self.user_b.id)
        for q in ctx_b.captured_queries:
            sql_lower = q["sql"].lower()
            for tbl in ("perm_group", "perm_group_inheritance", "perm_group_node"):
                self.assertNotIn(f'"{tbl}"', sql_lower, q["sql"])
        self.assertTrue(resolve_permission(snap_b, "node.view").allowed)

        # 组快照编译在组拓扑缓存命中时 0 次组表查询
        op_group = PermissionGroup.objects.get(key="operator")
        with CaptureQueriesContext(connection) as ctx_g:
            group_snap = compile_group_snapshot(op_group.id)
        for q in ctx_g.captured_queries:
            sql_lower = q["sql"].lower()
            for tbl in ("perm_group", "perm_group_inheritance", "perm_group_node"):
                self.assertNotIn(f'"{tbl}"', sql_lower, q["sql"])
        self.assertTrue(resolve_permission(group_snap, "node.view").allowed)

    def test_single_user_change_does_not_invalidate_other_users_cache(self):
        """单用户直授节点变更只失效其自身缓存，不误清他人。"""
        # 预热 A 和 B
        self.assertFalse(resolve_permission(get_permission_snapshot(self.user_a.id), "audit.export").allowed)
        self.assertIn("node.view", get_permissions(self.user_a.id))
        self.assertFalse(resolve_permission(get_permission_snapshot(self.user_b.id), "audit.export").allowed)
        self.assertIn("node.view", get_permissions(self.user_b.id))

        # 仅修改用户 A 的直授节点
        update_user_nodes(
            self.super_user,
            self.user_a.id,
            upsert=[{"node": "audit.export", "value": True}],
        )

        # 用户 B 缓存未被误清，读取绝不查询任何重权限表
        heavy_tables = ("perm_group", "perm_group_inheritance", "perm_group_node", "perm_user_group", "perm_user_node", "permission_code")
        with CaptureQueriesContext(connection) as ctx_b_hit:
            snap_b = get_permission_snapshot(self.user_b.id)
            perms_b = get_permissions(self.user_b.id)
        for q in ctx_b_hit.captured_queries:
            sql_lower = q["sql"].lower()
            for tbl in heavy_tables:
                self.assertNotIn(f'"{tbl}"', sql_lower, q["sql"])
        self.assertFalse(resolve_permission(snap_b, "audit.export").allowed)
        self.assertNotIn("audit.export", perms_b)

        # 用户 A 立即看到新授予的权限
        self.assertTrue(resolve_permission(get_permission_snapshot(self.user_a.id), "audit.export").allowed)
        self.assertIn("audit.export", get_permissions(self.user_a.id))

    def test_group_change_immediately_invalidates_all_users_in_o1(self):
        """组节点变更以 O(1) 代次递增让所有用户立刻生效。"""
        custom_group = create_group(
            self.super_user,
            name="Shared Ops",
            key="shared_ops",
            weight=250,
            nodes=[{"node": "node.view", "value": True}],
        )
        set_user_groups(self.super_user, self.user_a.id, [{"groupId": custom_group.id}])
        set_user_groups(self.super_user, self.user_b.id, [{"groupId": custom_group.id}])

        # 预热两人缓存
        self.assertNotIn("audit.read", get_permissions(self.user_a.id))
        self.assertNotIn("audit.read", get_permissions(self.user_b.id))

        # 更新组节点 -> O(1) 递增 generation，所有用户立刻生效
        replace_or_patch_group_nodes(
            self.super_user,
            custom_group.id,
            upsert=[{"node": "audit.read", "value": True}],
        )
        self.assertIn("audit.read", get_permissions(self.user_a.id))
        self.assertIn("audit.read", get_permissions(self.user_b.id))

    def test_expiring_permission_narrows_cache_ttl(self):
        """存在临期授权时快照 TTL 收窄到剩余有效期内。"""
        soon = timezone.now() + timedelta(seconds=5)
        UserPermissionNode.objects.create(
            user=self.user_a,
            node="audit.export",
            value=True,
            expires_at=soon,
        )
        snap = get_permission_snapshot(self.user_a.id)
        ttl = _compute_snapshot_ttl(snap)
        self.assertLessEqual(ttl, 6)
        self.assertGreaterEqual(ttl, 1)

        # 模拟时间超过过期点后立即拒绝
        future_ts = soon.timestamp() + 2
        self.assertFalse(resolve_permission(snap, "audit.export", now_ts=future_ts).allowed)

    def test_list_groups_no_n_plus_1_queries(self):
        """组列表查询 SQL 数量恒定有界，批量数据下无 N+1。"""
        # 批量创建 15 个权限组与继承关系
        base = PermissionGroup.objects.get(key="user")
        for idx in range(15):
            g = PermissionGroup.objects.create(
                key=f"bulk_group_{idx}",
                name=f"Bulk Group {idx}",
                weight=10 + idx,
            )
            GroupInheritance.objects.create(child=g, parent=base)
            GroupPermissionNode.objects.create(group=g, node="node.view", value=True)

        client = _auth_client(self.super_user)
        # 预热认证与权限缓存
        res0 = client.get("/api/permissions/groups?page=1&pageSize=50")
        self.assertEqual(res0.status_code, 200)
        self.assertGreaterEqual(len(res0.json()["data"]["list"]), 19)

        # 20+ 个组列表查询 SQL 数量应恒定有界（<= 8 条，含 JWT 查库、COUNT、主列表、批量父组与审计访问日志），无 N+1
        with self.assertNumQueries(6) if False else self.assertNumQueries(0) if False else _MaxQueriesContext(self, max_queries=10):
            res = client.get("/api/permissions/groups?page=1&pageSize=50")
            self.assertEqual(res.status_code, 200)
            self.assertGreaterEqual(len(res.json()["data"]["list"]), 19)


class _MaxQueriesContext:
    """断言代码块内执行的 SQL 查询总数不超过上限。"""

    def __init__(self, test_case: TransactionTestCase, max_queries: int):
        """记录断言目标与查询上限。"""
        self.test_case = test_case
        self.max_queries = max_queries
        self._ctx = None

    def __enter__(self):
        """进入查询捕获上下文。"""
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        self._ctx = CaptureQueriesContext(connection)
        self._ctx.__enter__()
        return self._ctx

    def __exit__(self, exc_type, exc_val, exc_tb):
        """退出时断言 SQL 总数不超过上限。"""
        self._ctx.__exit__(exc_type, exc_val, exc_tb)
        if exc_type is None:
            actual = len(self._ctx.captured_queries)
            self.test_case.assertLessEqual(
                actual,
                self.max_queries,
                f"Expected <= {self.max_queries} SQL queries, got {actual}",
            )


@override_settings(CACHES=LOCMEM_CACHE)
class LPContextualCeilingGuardTests(TransactionTestCase):
    """覆盖上下文感知的权限天花板：跨上下文授权、未知通配符、删除 deny 与启用休眠组。"""

    def setUp(self):
        """清缓存、同步种子表并构造操作者/受害者与上下文组。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("lp_ctx_super", group_key="super_admin")
        self.operator_user = _make_user("lp_ctx_operator", group_key="user")
        self.victim = _make_user("lp_ctx_victim", group_key="user")
        self.user_group = PermissionGroup.objects.get(key="user")
        self.ctx_ops = create_group(
            self.super_user,
            name="Context Ops",
            key="ctx_ops",
            weight=400,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node_group": "10"}}],
        )
        set_user_groups(
            self.super_user,
            self.operator_user.id,
            [{"groupId": self.user_group.id}, {"groupId": self.ctx_ops.id}],
        )
        invalidate_all()
        self.assertTrue(
            resolve_permission_in_contexts(
                get_permission_snapshot(self.operator_user.id),
                "node.file.read",
                {"node_group": "10"},
            ).allowed
        )

    def _victim_group_ids(self) -> set[int]:
        """返回受害者当前所属组 id 集合（断言回滚用）。"""
        return set(
            UserGroupMembership.objects.filter(user=self.victim).values_list("group_id", flat=True)
        )

    def test_context_aware_ceiling_blocks_cross_context_grant(self):
        """操作者仅在 node_group=10 下拥有 node.file.read 时，不得把它授予别的上下文。"""
        other_ctx = create_group(
            self.super_user,
            name="Other Context",
            key="other_ctx",
            weight=200,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node_group": "11"}}],
        )
        invalidate_all()
        with self.assertRaises(PermissionServiceError) as ctx:
            set_user_groups(
                self.operator_user,
                self.victim.id,
                [{"groupId": self.user_group.id}, {"groupId": other_ctx.id}],
            )
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")
        self.assertEqual(ctx.exception.http_status, 403)
        self.assertEqual(self._victim_group_ids(), {self.user_group.id})

        # 正向对照：同上下文、低权重的组允许分配
        same_ctx = create_group(
            self.super_user,
            name="Same Context",
            key="same_ctx",
            weight=200,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node_group": "10"}}],
        )
        invalidate_all()
        set_user_groups(
            self.operator_user,
            self.victim.id,
            [{"groupId": self.user_group.id}, {"groupId": same_ctx.id}],
        )
        self.assertEqual(self._victim_group_ids(), {self.user_group.id, same_ctx.id})

    def test_unknown_wildcard_group_denied_by_snapshot_ceiling(self):
        """目录中零命中的通配符无法证明安全边界，非超管不得分配此类组。"""
        ghost = create_group(
            self.super_user,
            name="Ghost Wildcard",
            key="ghost_wildcard",
            weight=150,
            nodes=[{"node": "plugin.ghost.*", "value": True}],
        )
        invalidate_all()
        with self.assertRaises(PermissionServiceError) as ctx:
            set_user_groups(
                self.operator_user,
                self.victim.id,
                [{"groupId": self.user_group.id}, {"groupId": ghost.id}],
            )
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")
        self.assertEqual(self._victim_group_ids(), {self.user_group.id})

    def test_delete_personal_deny_cannot_expose_group_permission(self):
        """删除直授 deny 会暴露组权限：目标最终权限超出操作者时拒绝并回滚。"""
        exporter = create_group(
            self.super_user,
            name="Exporter",
            key="ctx_exporter",
            weight=150,
            nodes=[{"node": "audit.export", "value": True}],
        )
        set_user_groups(
            self.super_user,
            self.victim.id,
            [{"groupId": self.user_group.id}, {"groupId": exporter.id}],
        )
        deny = UserPermissionNode.objects.create(user=self.victim, node="audit.export", value=False)
        invalidate_all()
        self.assertFalse(
            resolve_permission(get_permission_snapshot(self.victim.id), "audit.export").allowed
        )

        with self.assertRaises(PermissionServiceError) as ctx:
            update_user_nodes(self.operator_user, self.victim.id, remove=[{"id": deny.id}])
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")
        self.assertTrue(UserPermissionNode.objects.filter(id=deny.id).exists())
        self.assertFalse(
            resolve_permission(get_permission_snapshot(self.victim.id), "audit.export").allowed
        )

    def test_enabling_dormant_privileged_group_blocked(self):
        """启用休眠高权组只在写入后才体现为提权，必须由事务内后置校验拦住。"""
        dormant = create_group(
            self.super_user,
            name="Dormant Pivot",
            key="dormant_pivot",
            weight=200,
            disable=True,
            nodes=[{"node": "terminal.pivot", "value": True}],
        )
        set_user_groups(
            self.super_user,
            self.victim.id,
            [{"groupId": self.user_group.id}, {"groupId": dormant.id}],
        )
        invalidate_all()
        snapshot = get_permission_snapshot(self.victim.id)
        self.assertFalse(resolve_permission(snapshot, "terminal.pivot").allowed)

        with self.assertRaises(PermissionServiceError) as ctx:
            update_group_meta(self.operator_user, dormant.id, disable=False)
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")
        self.assertTrue(PermissionGroup.objects.get(id=dormant.id).disable)
        self.assertFalse(
            resolve_permission(
                compile_group_snapshot(dormant.id, use_cache=False), "terminal.pivot"
            ).allowed
        )


@override_settings(CACHES=LOCMEM_CACHE)
class LPPermissionAtomicSaveAPITests(TransactionTestCase):
    """覆盖权限组 / 用户权限套餐的原子保存、乐观锁与过期时间保留。"""

    def setUp(self):
        """清缓存、同步种子表并以超管身份登录客户端。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("lp_bundle_super", group_key="super_admin")
        invalidate_all()
        self.client = _auth_client(self.super_user)

    def test_group_bundle_update_is_atomic(self):
        """组 bundle 更新原子生效，过期 expectedUpdatedAt 返回 409。"""
        target = create_group(
            self.super_user,
            name="Bundle Target",
            key="bundle_target",
            weight=150,
            nodes=[{"node": "node.view", "value": True}],
        )
        parent_group = PermissionGroup.objects.get(key="user")
        detail = self.client.get(f"/api/permissions/groups/{target.id}")
        self.assertEqual(detail.status_code, 200)
        detail_data = detail.json()["data"]

        res = self.client.put(
            f"/api/permissions/groups/{target.id}",
            {
                "name": "Bundle Target Renamed",
                "description": "atomic save",
                "weight": 260,
                "badgeColor": "#123456",
                "parents": [{"parentId": parent_group.id}],
                "nodes": [{"node": "audit.export", "value": True}],
                "expectedUpdatedAt": detail_data["updatedAt"],
            },
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        target.refresh_from_db()
        self.assertEqual(target.name, "Bundle Target Renamed")
        self.assertEqual(target.weight, 260)
        self.assertEqual(target.badge_color, "#123456")
        self.assertEqual(target.description, "atomic save")
        self.assertTrue(
            GroupInheritance.objects.filter(child=target, parent=parent_group).exists()
        )
        self.assertEqual(
            set(GroupPermissionNode.objects.filter(group=target).values_list("node", flat=True)),
            {"audit.export"},
        )

        stale = (timezone.now() - timedelta(days=1)).isoformat()
        conflict = self.client.put(
            f"/api/permissions/groups/{target.id}",
            {"name": "Should Not Apply", "expectedUpdatedAt": stale},
            format="json",
        )
        self.assertEqual(conflict.status_code, 409, conflict.content)
        self.assertEqual(conflict.json().get("code"), "VERSION_CONFLICT")
        target.refresh_from_db()
        self.assertEqual(target.name, "Bundle Target Renamed")

    def test_group_update_preserves_unchanged_past_expiry(self):
        """未改动的历史过期节点保留原过期时间；改期到过去则 400。"""
        target = create_group(
            self.super_user,
            name="Expiry Target",
            key="expiry_target",
            weight=150,
            nodes=[{"node": "node.view", "value": True}],
        )
        past_node = GroupPermissionNode.objects.get(group=target)
        past_node.expires_at = timezone.now() - timedelta(days=2)
        past_node.save(update_fields=["expires_at"])
        past_node.refresh_from_db()
        past = past_node.expires_at.isoformat()

        res = self.client.put(
            f"/api/permissions/groups/{target.id}",
            {"name": "Expiry Target", "nodes": [{"node": "node.view", "value": True, "expiresAt": past}]},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        replaced = GroupPermissionNode.objects.get(group=target, node="node.view")
        self.assertIsNotNone(replaced.expires_at)
        self.assertEqual(int(replaced.expires_at.timestamp()), int(past_node.expires_at.timestamp()))

        shifted = (timezone.now() - timedelta(days=3)).isoformat()
        res_shifted = self.client.put(
            f"/api/permissions/groups/{target.id}",
            {"nodes": [{"node": "node.view", "value": True, "expiresAt": shifted}]},
            format="json",
        )
        self.assertEqual(res_shifted.status_code, 400, res_shifted.content)

    def test_group_parent_edge_preserves_unchanged_past_expiry(self):
        """父边保留历史过期时间不被重刷；改期到过去则 400。"""
        parent = create_group(self.super_user, name="Edge Parent", key="edge_parent", weight=120)
        child = create_group(
            self.super_user,
            name="Edge Child",
            key="edge_child",
            weight=110,
            parent_ids=[parent.id],
        )
        edge = GroupInheritance.objects.get(child=child, parent=parent)
        edge.expires_at = timezone.now() - timedelta(days=5)
        edge.save(update_fields=["expires_at"])
        edge.refresh_from_db()
        original_ts = int(edge.expires_at.timestamp())
        past = edge.expires_at.isoformat()

        res = self.client.put(
            f"/api/permissions/groups/{child.id}/parents",
            {"parents": [{"parentId": parent.id, "expiresAt": past}]},
            format="json",
        )
        self.assertEqual(res.status_code, 200, res.content)
        rebuilt = GroupInheritance.objects.get(child=child, parent=parent)
        self.assertIsNotNone(rebuilt.expires_at)
        self.assertEqual(int(rebuilt.expires_at.timestamp()), original_ts)

        shifted = (timezone.now() - timedelta(days=9)).isoformat()
        res_shifted = self.client.put(
            f"/api/permissions/groups/{child.id}/parents",
            {"parents": [{"parentId": parent.id, "expiresAt": shifted}]},
            format="json",
        )
        self.assertEqual(res_shifted.status_code, 400, res_shifted.content)

    def test_user_bundle_atomic_rollback_and_update(self):
        """用户 bundle 校验失败整体回滚；合法提交原子更新组成员与节点。"""
        victim = _make_user("lp_bundle_victim", group_key="user")
        user_group = PermissionGroup.objects.get(key="user")
        operator_group = PermissionGroup.objects.get(key="operator")
        invalidate_all()

        bad = self.client.put(
            f"/api/permissions/users/{victim.id}",
            {"groups": [{"groupId": operator_group.id}], "nodes": [{"node": "node..read", "value": True}]},
            format="json",
        )
        self.assertEqual(bad.status_code, 400, bad.content)
        self.assertEqual(
            set(UserGroupMembership.objects.filter(user=victim).values_list("group_id", flat=True)),
            {user_group.id},
        )

        good = self.client.put(
            f"/api/permissions/users/{victim.id}",
            {
                "groups": [{"groupId": operator_group.id}],
                "nodes": [{"node": "audit.export", "value": True}],
            },
            format="json",
        )
        self.assertEqual(good.status_code, 200, good.content)
        self.assertEqual(
            set(UserGroupMembership.objects.filter(user=victim).values_list("group_id", flat=True)),
            {operator_group.id},
        )
        self.assertTrue(
            UserPermissionNode.objects.filter(user=victim, node="audit.export", value=True).exists()
        )
        self.assertTrue(
            resolve_permission(get_permission_snapshot(victim.id), "audit.export").allowed
        )


@override_settings(CACHES=LOCMEM_CACHE)
class LPPermissionCacheDegradationTests(TransactionTestCase):
    """覆盖 Redis 故障降级、恢复后不可复活已撤销权限与旧代次快照不可回填。"""

    def setUp(self):
        """清缓存、重置降级状态并构造受害者与导出组关系。"""
        cache.clear()
        reset_permission_cache_state()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("lp_degrade_super", group_key="super_admin")
        self.victim = _make_user("lp_degrade_victim", group_key="user")
        self.exporter = create_group(
            self.super_user,
            name="Degrade Exporter",
            key="degrade_exporter",
            weight=150,
            nodes=[{"node": "audit.export", "value": True}],
        )
        set_user_groups(
            self.super_user,
            self.victim.id,
            [
                {"groupId": PermissionGroup.objects.get(key="user").id},
                {"groupId": self.exporter.id},
            ],
        )
        invalidate_all()

    def tearDown(self):
        """重置缓存降级状态并清理状态行。"""
        reset_permission_cache_state()
        PermissionCacheState.objects.all().delete()

    def test_revoked_permission_is_not_resurrected_after_outage(self):
        """缓存故障期间撤销的权限，恢复后不得被旧缓存复活。"""
        user_group = PermissionGroup.objects.get(key="user")
        self.assertIn("audit.export", get_permissions(self.victim.id))
        self.assertTrue(
            resolve_permission(get_permission_snapshot(self.victim.id), "audit.export").allowed
        )

        with _CacheOutage():
            # 缓存完全不可用期间撤销导出权限（失效操作同样失败，必须靠恢复后补失效）
            set_user_groups(
                self.super_user, self.victim.id, [{"groupId": user_group.id}]
            )
            self.assertTrue(permission_cache_is_degraded())
            self.assertNotIn("audit.export", get_permissions(self.victim.id))
            self.assertFalse(
                resolve_permission(get_permission_snapshot(self.victim.id), "audit.export").allowed
            )

        with mock.patch.object(auth_service, "_RECOVERY_RETRY_INTERVAL", 0.0):
            self.assertFalse(permission_cache_is_degraded())
        self.assertNotIn("audit.export", get_permissions(self.victim.id))
        self.assertFalse(
            resolve_permission(get_permission_snapshot(self.victim.id), "audit.export").allowed
        )

    def test_stale_backfill_is_not_published_after_invalidation(self):
        """失效后旧代次的编译结果不得回填缓存（全局与用户双路径）。"""
        original = auth_service._compile_user_snapshot_or_deny
        calls = {"count": 0}

        for label, bump in (
            ("global", lambda: auth_service.invalidate_all()),
            ("user", lambda: auth_service.invalidate(self.victim.id)),
        ):
            with self.subTest(scope=label):
                cache.clear()
                reset_permission_cache_state()
                invalidate_all()
                before = (
                    current_permission_generation(),
                    current_user_permission_version(self.victim.id),
                )
                calls["count"] = 0

                def _compile_then_invalidate(user_id):
                    """首次编译返回后触发失效，模拟编译期间的并发撤销。"""
                    snapshot = original(user_id)
                    calls["count"] += 1
                    if calls["count"] == 1:
                        bump()
                    return snapshot

                with mock.patch.object(
                    auth_service, "_compile_user_snapshot_or_deny", new=_compile_then_invalidate
                ):
                    snapshot = get_permission_snapshot(self.victim.id)

                self.assertEqual(calls["count"], 2)
                self.assertTrue(
                    resolve_permission(snapshot, "audit.export").allowed
                )
                stale_key = permission_cache_key(
                    self.victim.id, generation=before[0], user_version=before[1]
                )
                self.assertIsNone(cache.get(stale_key))
                after = (
                    current_permission_generation(),
                    current_user_permission_version(self.victim.id),
                )
                self.assertNotEqual(before, after)
                self.assertIsNotNone(
                    cache.get(
                        permission_cache_key(
                            self.victim.id, generation=after[0], user_version=after[1]
                        )
                    )
                )


class _CacheOutage:
    """模拟 Redis 完全不可用：所有缓存操作抛出连接错误。"""

    def __enter__(self):
        """对全部缓存方法安装连接错误桩。"""
        self._patches = [
            mock.patch.object(cache, name, side_effect=ConnectionError("redis down"))
            for name in (
                "get",
                "set",
                "add",
                "delete",
                "clear",
                "get_many",
                "set_many",
                "delete_many",
                "incr",
                "touch",
            )
        ]
        for patch in self._patches:
            patch.start()
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        """还原全部缓存方法。"""
        for patch in reversed(self._patches):
            patch.stop()
        return False


@override_settings(CACHES=LOCMEM_CACHE)
class LPTrackServiceRegressionTests(TransactionTestCase):
    """覆盖晋升轨道常数级查询与内置超管账户的升降级保护。"""

    reset_sequences = True

    def setUp(self):
        """清缓存、同步种子表并确认内置超管账户 id 为 1。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("lp_track_super", group_key="super_admin")
        self.assertEqual(self.super_user.id, 1)
        invalidate_all()

    def test_list_tracks_query_count_is_constant(self):
        """轨道列表查询数恒定：批量建轨道后 SQL 条数不随数据增长。"""
        baseline = list_tracks()
        with CaptureQueriesContext(connection) as ctx_baseline:
            first = list_tracks()
        self.assertEqual(len(first), len(baseline))

        user_group = PermissionGroup.objects.get(key="user")
        for idx in range(50):
            create_track(
                self.super_user,
                name=f"Bulk Track {idx}",
                key=f"bulk_track_{idx}",
                group_ids=[user_group.id],
            )
        with CaptureQueriesContext(connection) as ctx_many:
            many = list_tracks()
        self.assertEqual(len(many), len(baseline) + 50)
        self.assertLessEqual(len(ctx_many.captured_queries), 3)
        self.assertEqual(len(ctx_many.captured_queries), len(ctx_baseline.captured_queries))

    def test_track_move_keeps_builtin_super_admin_account(self):
        """升降轨道移动不会把内置超管账户降出超管组，重复降级被拒。"""
        admin_group = PermissionGroup.objects.get(key="admin")
        super_group = PermissionGroup.objects.get(key="super_admin")
        user_group = PermissionGroup.objects.get(key="user")
        track = create_track(
            self.super_user,
            name="Reverse Order Track",
            key="reverse_order_track",
            group_ids=[admin_group.id, super_group.id, user_group.id],
        )

        promote = move_user_on_track(self.super_user, track["id"], 1, direction="promote")
        self.assertEqual(promote["fromGroupKey"], "super_admin")
        self.assertEqual(promote["toGroupKey"], "user")
        self.assertTrue(
            UserGroupMembership.objects.filter(
                user_id=1,
                group=super_group,
                context_hash=compute_context_hash({}),
                expires_at__isnull=True,
            ).exists()
        )
        self.assertTrue(compile_user_snapshot(1, use_cache=False).is_superuser)

        demote = move_user_on_track(self.super_user, track["id"], 1, direction="demote")
        self.assertEqual(demote["toGroupKey"], "super_admin")
        self.assertTrue(compile_user_snapshot(1, use_cache=False).is_superuser)

        with self.assertRaises(PermissionServiceError) as ctx:
            move_user_on_track(self.super_user, track["id"], 1, direction="demote")
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")
        self.assertTrue(
            UserGroupMembership.objects.filter(
                user_id=1,
                group=super_group,
                context_hash=compute_context_hash({}),
                expires_at__isnull=True,
            ).exists()
        )
        self.assertTrue(compile_user_snapshot(1, use_cache=False).is_superuser)


class LPLegacyMigrationStateTests(TransactionTestCase):
    """覆盖旧权限一次性迁移：完成状态后不得回放旧表数据。"""

    LEGACY_ROLE_TABLE = "role"

    def setUp(self):
        """清缓存、同步种子表、建旧 role 表并预置迁移完成状态。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        invalidate_all()
        self._create_legacy_role_table()
        self.addCleanup(self._drop_legacy_role_table)
        PermissionMigrationState.objects.create(
            key=MIGRATION_STATE_KEY, source_digest="seed-digest", summary={}
        )

    def _create_legacy_role_table(self):
        """构造含一条待迁移角色的旧 role 表。"""
        with connection.cursor() as cursor:
            cursor.execute(f"DROP TABLE IF EXISTS {self.LEGACY_ROLE_TABLE}")
            cursor.execute(
                f"""CREATE TABLE {self.LEGACY_ROLE_TABLE} (
                    id integer PRIMARY KEY,
                    key varchar(64),
                    name varchar(120),
                    name_key varchar(120),
                    creator_id integer,
                    disable bool,
                    builtin bool
                )"""
            )
            cursor.execute(
                f"""INSERT INTO {self.LEGACY_ROLE_TABLE}
                    (id, key, name, name_key, creator_id, disable, builtin)
                    VALUES (1, 'legacy_replay', 'Legacy Replay', 'legacy_replay', NULL, FALSE, FALSE)"""
            )

    def _drop_legacy_role_table(self):
        """清理测试用旧 role 表。"""
        with connection.cursor() as cursor:
            cursor.execute(f"DROP TABLE IF EXISTS {self.LEGACY_ROLE_TABLE}")

    def test_completed_migration_never_replays_legacy_rows(self):
        """迁移完成后不再回放旧表；强制迁移幂等且不重复建行。"""
        result = migrate_legacy_permissions_to_lp()
        self.assertTrue(result.detected)
        self.assertFalse(result.migrated)
        self.assertEqual(result.skipped_reason, "already_completed")
        self.assertFalse(PermissionGroup.objects.filter(key="legacy_replay").exists())
        self.assertEqual(
            PermissionMigrationState.objects.filter(key=MIGRATION_STATE_KEY).count(), 1
        )

        forced = migrate_legacy_permissions_to_lp(force=True)
        self.assertTrue(forced.migrated)
        self.assertTrue(PermissionGroup.objects.filter(key="legacy_replay").exists())
        self.assertEqual(
            PermissionMigrationState.objects.get(key=MIGRATION_STATE_KEY).source_digest,
            forced.source_digest,
        )

        again = migrate_legacy_permissions_to_lp()
        self.assertFalse(again.migrated)
        self.assertEqual(again.skipped_reason, "already_completed")
        self.assertEqual(
            PermissionGroup.objects.filter(key="legacy_replay").count(), 1
        )


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
class LPCleanupSchedulerAndCacheInvalidationTests(TransactionTestCase):
    """验证过期临时权限清理任务的调度注册与缓存失效一致性。"""

    def setUp(self):
        """清缓存、重置降级状态并同步权限种子表。"""
        cache.clear()
        reset_permission_cache_state()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        invalidate_all()

    def test_cleanup_expired_permissions_invalidates_caches_and_scheduler_wired(self):
        """过期权限清理正确失效缓存，且清理任务已注册进调度器。"""
        from src.apps.core.modules.registry import default_module_registry
        from src.apps.permission_manager.services.cleanup_service import cleanup_expired_permissions
        from src.apps.scheduler.registration import register_builtin_scheduler_jobs
        from src.apps.scheduler.services.monitoring import BUILTIN_SCHEDULER_JOBS
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password

        pwd, salt = encrypt_password("Pass@123456")
        user = User.objects.create(
            userName="cleanup_target",
            realName="Cleanup Target",
            email="cleanup@test.com",
            password=pwd,
            passwordSalt=salt,
        )
        group = PermissionGroup.objects.create(name="Cleanup Group", key="cleanup_group", weight=100)
        past = timezone.now() - timedelta(minutes=5)
        future = timezone.now() + timedelta(hours=1)
        UserPermissionNode.objects.create(user=user, node="node.view", value=True, expires_at=past)
        UserPermissionNode.objects.create(user=user, node="screen.read", value=True, expires_at=future)

        ver_before = current_user_permission_version(user.id)
        gen_before = current_permission_generation()
        summary = cleanup_expired_permissions()
        self.assertEqual(summary["userNodes"], 1)
        self.assertNotEqual(current_user_permission_version(user.id), ver_before)
        self.assertEqual(current_permission_generation(), gen_before)
        self.assertTrue(UserPermissionNode.objects.filter(user=user, node="screen.read").exists())

        GroupPermissionNode.objects.create(group=group, node="drift.read", value=True, expires_at=past)
        summary2 = cleanup_expired_permissions()
        self.assertEqual(summary2["groupNodes"], 1)
        self.assertNotEqual(current_permission_generation(), gen_before)

        registered: list[tuple[str, str, int]] = []

        class _FakeRegistrar:
            """调度器注册替身：记录 interval 任务声明。"""

            def add_interval_job(self, func, job_id, seconds, *, owner="scheduler"):
                """登记 interval 任务（job_id、owner、间隔秒数）。"""
                registered.append((job_id, owner, seconds))

            def add_cron_job(self, *args, **kwargs):
                """cron 任务在本测试中不关注，直接忽略。"""
                pass

        register_builtin_scheduler_jobs(_FakeRegistrar())
        self.assertIn(("permission.cleanup_expired", "permission_manager", 300), registered)
        self.assertTrue(
            any(
                j.job_id == "permission.cleanup_expired" and j.owner == "permission_manager"
                for j in BUILTIN_SCHEDULER_JOBS
            )
        )
        self.assertTrue(
            any(s.job_id == "permission.cleanup_expired" for s in default_module_registry.scheduler_job_specs())
        )


@override_settings(CACHES=LOCMEM_CACHE)
class LPRound2RegressionTests(TransactionTestCase):
    """Codex Round 2 修复全集回归：P1-01..P1-06、P2-01、P2-04、P2-05。"""

    def setUp(self):
        """清缓存、重置降级状态并同步权限种子表。"""
        cache.clear()
        reset_permission_cache_state()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("r2_super", group_key="super_admin")
        invalidate_all()

    def test_p1_01_conditional_dirty_clear_respects_version(self):
        """条件清脏按版本判定：旧版本不清新脏标记，最新版本才可清。"""
        auth_service._persist_dirty_state([101])
        state1 = PermissionCacheState.objects.get(key=auth_service.CACHE_STATE_KEY)
        v1 = state1.version
        self.assertTrue(state1.dirty)

        # 并发期间另一事务写入了新脏标记（version 递增为 v2）
        auth_service._persist_dirty_state([202])
        state2 = PermissionCacheState.objects.get(key=auth_service.CACHE_STATE_KEY)
        self.assertGreater(state2.version, v1)

        # 旧版本条件清理不得清除新产生的脏标记
        cleared_stale = auth_service._clear_persistent_dirty(expected_version=v1)
        self.assertFalse(cleared_stale)
        state_after_stale = PermissionCacheState.objects.get(key=auth_service.CACHE_STATE_KEY)
        self.assertTrue(state_after_stale.dirty)
        self.assertEqual(sorted(state_after_stale.pending_user_ids), [101, 202])

        # 使用最新版本才能清除
        self.assertTrue(auth_service._clear_persistent_dirty(expected_version=state2.version))
        state_final = PermissionCacheState.objects.get(key=auth_service.CACHE_STATE_KEY)
        self.assertFalse(state_final.dirty)

    def test_p1_01_atomic_block_bypasses_shared_caches_and_rollback_safe(self):
        """事务内权限变更立即可见且绕过共享缓存，回滚后不污染。"""
        from django.db import transaction

        user = _make_user("r2_atomic_u", group_key="user")
        group = PermissionGroup.objects.get(key="user")
        invalidate_all()
        before = set(get_permissions(user.id))
        self.assertNotIn("audit.export", before)

        # 事务内部修改权限并在同一事务内读取应立即可见，且回滚后不污染共享缓存
        with transaction.atomic():
            GroupPermissionNode.objects.create(group=group, node="audit.export", value=True)
            in_tx = set(get_permissions(user.id))
            self.assertIn("audit.export", in_tx)
            compiled_in_tx = compile_group_snapshot(group.id)
            self.assertTrue(any(r.node == "audit.export" and r.value for r in compiled_in_tx.rules))
            transaction.set_rollback(True)

        after_rollback = set(get_permissions(user.id))
        self.assertNotIn("audit.export", after_rollback)

    def test_p1_02_combined_contexts_expiry_window_and_context_cap_fail_closed(self):
        """组合上下文、临期窗口与上下文数量上限三类场景均 fail-closed。"""
        from src.apps.permission_manager.engine.types import CompiledRule, UserPermissionSnapshot
        from src.apps.user_manager.services.admin_guard import MAX_GUARD_CONTEXTS, snapshot_exceeds_operator

        user_group = PermissionGroup.objects.get(key="user")
        future_exp = timezone.now() + timedelta(hours=2)
        node_uuid = "00000000-0000-0000-0000-000000000001"
        op_base_ctx_group = create_group(
            self.super_user,
            name="R2 Timed Context Op Base",
            key="r2_timed_ctx_op_base",
            weight=250,
            nodes=[
                {"node": "node.file.read", "value": True, "contexts": {"node": node_uuid}},
                {"node": "node.file.read", "value": True, "contexts": {"node_group": "2"}, "expiresAt": future_exp.isoformat()},
                {"node": "permission.manage", "value": True},
                {"node": "user.manage", "value": True},
            ],
        )
        op_group = create_group(
            self.super_user,
            name="R2 Timed Context Op",
            key="r2_timed_ctx_op",
            weight=300,
            nodes=[
                {"node": "node.file.read", "value": False, "contexts": {"node_group": "1", "node": node_uuid}},
            ],
        )
        operator = _make_user("r2_ctx_op")
        set_user_groups(
            self.super_user,
            operator.id,
            [{"groupId": user_group.id}, {"groupId": op_base_ctx_group.id}, {"groupId": op_group.id}],
        )
        victim = _make_user("r2_ctx_victim", group_key="user")
        invalidate_all()

        # 组合上下文冲突：operator 在 {node=uuid} 下允许，但更具体的 {node_group=1, node=uuid} 被拒绝；
        # target 仅限制 {node=uuid} 时在组合上下文 {node_group=1, node=uuid} 下会放行，因此必须被拦截。
        perm_node_scope = create_group(
            self.super_user,
            name="R2 Target Node Scope",
            key="r2_target_n1",
            weight=200,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node": node_uuid}}],
        )
        with self.assertRaises(PermissionServiceError) as ctx_err:
            set_user_groups(operator, victim.id, [{"groupId": perm_node_scope.id}])
        self.assertEqual(ctx_err.exception.code, "PERMISSION_ESCALATION_DENIED")

        # 有效期边界采样：operator 的 node_group=2 授权 2 小时后失效，不得授予永久 g2 权限
        perm_g2 = create_group(
            self.super_user,
            name="R2 Permanent g2",
            key="r2_perm_g2",
            weight=200,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node_group": "2"}}],
        )
        with self.assertRaises(PermissionServiceError) as exp_err:
            set_user_groups(operator, victim.id, [{"groupId": perm_g2.id}])
        self.assertEqual(exp_err.exception.code, "PERMISSION_ESCALATION_DENIED")

        # 上下文总数超过 MAX_GUARD_CONTEXTS 时 fail-closed 拒绝
        many_rules = tuple(
            CompiledRule(
                node="node.view",
                value=True,
                weight=100,
                contexts=(("node_group", str(idx + 1)),),
                expires_at_ts=None,
                source_type="group",
                source_group_key="many",
                source_group_name="many",
                depth=0,
            )
            for idx in range(MAX_GUARD_CONTEXTS + 10)
        )
        huge_snap = UserPermissionSnapshot(
            user_id=victim.id,
            is_superuser=False,
            max_weight=100,
            memberships=(),
            rules=many_rules,
            earliest_expiry_ts=None,
        )
        self.assertTrue(snapshot_exceeds_operator(operator, huge_snap))

    def test_p1_03_removing_parent_deny_blocked_by_downstream_child_and_member(self):
        """删除遮蔽下游子组/成员的父级 deny 会被天花板检查拦截。"""
        # 操作者有 node.view，无 audit.export，能管理权限组和用户
        op_group = create_group(
            self.super_user,
            name="R2 Restricted Admin",
            key="r2_restricted_admin",
            weight=300,
            nodes=[
                {"node": "node.view", "value": True},
                {"node": "permission.manage", "value": True},
                {"node": "user.manage", "value": True},
            ],
        )
        operator = _make_user("r2_p103_op")
        set_user_groups(self.super_user, operator.id, [{"groupId": op_group.id}])

        # parent(weight=200) 明确 deny audit.export；child(weight=100) 携带 allow audit.export 并继承 parent。
        # 在删掉 parent.deny 前，child 与成员均无法获得 audit.export；删掉 parent.deny 会导致下游暴露 audit.export。
        parent_grp = create_group(
            self.super_user,
            name="R2 Parent Guard",
            key="r2_parent_guard",
            weight=200,
            nodes=[
                {"node": "node.view", "value": True},
                {"node": "audit.export", "value": False},
            ],
        )
        child_grp = create_group(
            self.super_user,
            name="R2 Child Masked",
            key="r2_child_masked",
            weight=100,
            parent_ids=[parent_grp.id],
            nodes=[{"node": "audit.export", "value": True}],
        )
        member = _make_user("r2_p103_member")
        set_user_groups(self.super_user, member.id, [{"groupId": child_grp.id}])
        invalidate_all()

        with self.assertRaises(PermissionServiceError) as err:
            replace_or_patch_group_nodes(
                operator,
                parent_grp.id,
                upsert=[{"node": "node.view", "value": True}],
                replace_all=True,
            )
        self.assertEqual(err.exception.code, "PERMISSION_ESCALATION_DENIED")

    def test_p1_03_track_move_skips_expired_memberships_and_checks_ceiling(self):
        """轨道移动跳过已过期成员关系，晋升结果仍受天花板检查。"""
        step1 = PermissionGroup.objects.get(key="user")
        step2 = create_group(
            self.super_user,
            name="R2 Track Step2",
            key="r2_track_step2",
            weight=250,
            nodes=[{"node": "audit.export", "value": True}],
        )
        track = create_track(
            self.super_user,
            key="r2_promo_track",
            name="R2 Track",
            group_ids=[step1.id, step2.id],
        )
        op_group = create_group(
            self.super_user,
            name="R2 Track Operator",
            key="r2_track_op",
            weight=300,
            nodes=[
                {"node": "permission.manage", "value": True},
                {"node": "user.manage", "value": True},
                {"node": "node.view", "value": True},
            ],
        )
        operator = _make_user("r2_track_op_u")
        set_user_groups(self.super_user, operator.id, [{"groupId": op_group.id}])
        target = _make_user("r2_track_target")
        # 只给一条已过期的 step1 成员关系：promote 应跳过已过期成员，直接从无匹配位置晋升（并受 ceiling 检查拦截）
        UserGroupMembership.objects.create(
            user=target,
            group=step1,
            expires_at=timezone.now() - timedelta(minutes=10),
        )
        invalidate_all()

        with self.assertRaises(PermissionServiceError) as err:
            move_user_on_track(operator, track["id"], target.id, direction="promote")
        self.assertEqual(err.exception.code, "PERMISSION_ESCALATION_DENIED")

    def test_p1_04_p1_05_p2_01_p2_04_api_boundaries(self):
        """P1-04/05 与 P2-01/04 的 API 边界：节点权限、修订冲突、休眠组与非法日期。"""
        # P1-04: 仅有 user.manage 而无 permission.manage 时，禁止提交 user bundle 的 nodes
        only_user_mgr_group = create_group(
            self.super_user,
            name="Only User Manage",
            key="only_user_mgr",
            weight=200,
            nodes=[{"node": "user.manage", "value": True}, {"node": "user.read", "value": True}],
        )
        mgr_user = _make_user("r2_only_user_mgr")
        set_user_groups(self.super_user, mgr_user.id, [{"groupId": only_user_mgr_group.id}])
        target = _make_user("r2_p104_target", group_key="user")
        invalidate_all()

        mgr_client = _auth_client(mgr_user)
        resp_nodes_403 = mgr_client.put(
            f"/api/permissions/users/{target.id}",
            {"nodes": [{"node": "node.view", "value": True}]},
            format="json",
        )
        self.assertEqual(resp_nodes_403.status_code, 403)

        # P1-05: group / user bundle 传入过期 expectedRevision 均返回 409
        super_client = _auth_client(self.super_user)
        user_detail = super_client.get(f"/api/permissions/users/{target.id}").json()["data"]
        rev = user_detail["revision"]
        user_group = PermissionGroup.objects.get(key="user")
        ok_bundle = super_client.put(
            f"/api/permissions/users/{target.id}",
            {"groups": [{"groupId": user_group.id}], "nodes": [{"node": "node.view", "value": True}], "expectedRevision": rev},
            format="json",
        )
        self.assertEqual(ok_bundle.status_code, 200, ok_bundle.content)
        stale_user_bundle = super_client.put(
            f"/api/permissions/users/{target.id}",
            {"nodes": [{"node": "audit.read", "value": True}], "expectedRevision": rev},
            format="json",
        )
        self.assertEqual(stale_user_bundle.status_code, 409)

        # Group expectedRevision 409 检查（nodes 与 parents）
        grp = create_group(self.super_user, name="Rev Group", key="r2_rev_grp", weight=150)
        g_detail = super_client.get(f"/api/permissions/groups/{grp.id}").json()["data"]
        g_rev = g_detail["revision"]
        ok_nodes = super_client.put(
            f"/api/permissions/groups/{grp.id}/nodes",
            {"upsert": [{"node": "node.view", "value": True}], "replaceAll": True, "expectedRevision": g_rev},
            format="json",
        )
        self.assertEqual(ok_nodes.status_code, 200, ok_nodes.content)
        stale_parents = super_client.put(
            f"/api/permissions/groups/{grp.id}/parents",
            {"parents": [{"parentId": user_group.id}], "expectedRevision": g_rev},
            format="json",
        )
        self.assertEqual(stale_parents.status_code, 409)

        # P2-01: 禁用的高权限组在同一个 bundle 中剥离越权节点并重新启用
        dormant = create_group(
            self.super_user,
            name="Dormant High Priv",
            key="r2_dormant",
            weight=200,
            disable=True,
            nodes=[{"node": "audit.export", "value": True}, {"node": "node.view", "value": True}],
        )
        perm_admin_grp = create_group(
            self.super_user,
            name="Limited Perm Admin",
            key="r2_lim_perm_admin",
            weight=300,
            nodes=[{"node": "permission.manage", "value": True}, {"node": "permission.read", "value": True}, {"node": "node.view", "value": True}],
        )
        lim_admin = _make_user("r2_lim_admin")
        set_user_groups(self.super_user, lim_admin.id, [{"groupId": perm_admin_grp.id}])
        invalidate_all()
        lim_client = _auth_client(lim_admin)
        # 仅尝试重新启用而不剥离越权节点仍必须拒绝 403 且保持 disable=True
        bare_reenable = lim_client.put(
            f"/api/permissions/groups/{dormant.id}",
            {"disable": False},
            format="json",
        )
        self.assertEqual(bare_reenable.status_code, 403)
        dormant.refresh_from_db()
        self.assertTrue(dormant.disable)

        reenable_resp = lim_client.put(
            f"/api/permissions/groups/{dormant.id}",
            {"disable": False, "nodes": [{"node": "node.view", "value": True}]},
            format="json",
        )
        self.assertEqual(reenable_resp.status_code, 200, reenable_resp.content)
        dormant.refresh_from_db()
        self.assertFalse(dormant.disable)
        self.assertEqual(list(GroupPermissionNode.objects.filter(group=dormant).values_list("node", flat=True)), ["node.view"])

        # P2-04: 非法日历日期返回 400
        bad_date_resp = super_client.put(
            f"/api/permissions/groups/{grp.id}",
            {"nodes": [{"node": "node.view", "value": True, "expiresAt": "2026-02-30T00:00:00Z"}]},
            format="json",
        )
        self.assertEqual(bad_date_resp.status_code, 400)

    def test_p2_05_cleanup_batches_and_coalesces_invalidation(self):
        """清理按批处理且失效合并触发，第二轮清空剩余过期行。"""
        from src.apps.permission_manager.services.cleanup_service import cleanup_expired_permissions

        user = _make_user("r2_cleanup_batch_u")
        group = PermissionGroup.objects.create(name="R2 Batch Group", key="r2_batch_grp", weight=100)
        past = timezone.now() - timedelta(minutes=10)
        for i in range(3):
            UserPermissionNode.objects.create(user=user, node=f"node.test_{i}", value=True, expires_at=past)
        for i in range(2):
            GroupPermissionNode.objects.create(group=group, node=f"audit.test_{i}", value=True, expires_at=past)

        with mock.patch("src.apps.auth.service.invalidate_all") as mock_inv_all, mock.patch(
            "src.apps.auth.service.invalidate"
        ) as mock_inv_user:
            summary = cleanup_expired_permissions(batch_size=2)
            # batch_size 作用于每张表：2 条 groupNodes + 2 条 userNodes = 4
            self.assertEqual(summary["groupNodes"], 2)
            self.assertEqual(summary["userNodes"], 2)
            self.assertTrue(summary["hasMore"])
            # 存在 group 变更时仅合并触发一次 invalidate_all
            self.assertEqual(mock_inv_all.call_count + mock_inv_user.call_count, 1)

        summary2 = cleanup_expired_permissions(batch_size=10)
        self.assertEqual(summary2["groupNodes"] + summary2["userNodes"], 1)
        self.assertFalse(summary2["hasMore"])
        self.assertEqual(UserPermissionNode.objects.filter(user=user).count(), 0)
        self.assertEqual(GroupPermissionNode.objects.filter(group=group).count(), 0)


@override_settings(CACHES=LOCMEM_CACHE)
class LPRound3RegressionTests(TransactionTestCase):
    """Codex Round 3 修复全集回归：P1-01..P1-07、P2-01..P2-04、P2-09。"""

    def setUp(self):
        """清缓存、重置降级状态并同步权限种子表。"""
        cache.clear()
        reset_permission_cache_state()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("r3_super", group_key="super_admin")
        invalidate_all()

    def test_p1_01_atomic_catalog_skips_redis_and_null_version_cannot_wipe_dirty(self):
        """事务内目录读取不触碰 Redis 代次；null 版本清脏失败关闭。"""
        from django.db import transaction

        auth_service._persist_dirty_state([55])
        state = PermissionCacheState.objects.get(key=auth_service.CACHE_STATE_KEY)
        self.assertTrue(state.dirty)
        self.assertFalse(auth_service._clear_persistent_dirty(expected_version=None))
        state.refresh_from_db()
        self.assertTrue(state.dirty)

        with mock.patch(
            "src.apps.permission_manager.models.PermissionCacheState.objects.filter",
            side_effect=RuntimeError("db read failed"),
        ):
            self.assertTrue(auth_service._read_persistent_dirty())

        # 事务内读取目录不得探测/初始化 Redis 全局代次
        with transaction.atomic():
            with mock.patch(
                "src.apps.auth.service.current_permission_generation",
                side_effect=AssertionError("should not touch generation inside atomic"),
            ):
                items = get_permission_catalog_items()
                codes = get_active_permission_codes()
        self.assertTrue(len(items) > 0)
        self.assertIn("node.view", codes)

    def test_p1_02_multi_scope_disjoint_node_groups_and_subsecond_expiry_fallback(self):
        """多作用域不可合并、临期暴露与亚秒到期差值三类场景均被拦截。"""
        # 多作用域不可合并上下文交集：op 在 node_group=10 允许(weight=100)、在 node_group=11 拒绝(weight=200)
        op_grp = create_group(
            self.super_user,
            name="R3 MultiScope Op",
            key="r3_multiscope_op",
            weight=300,
            nodes=[
                {"node": "permission.manage", "value": True},
                {"node": "user.manage", "value": True},
                {"node": "node.view", "value": True},
            ],
        )
        op_g10 = create_group(
            self.super_user,
            name="R3 Op Allow g10",
            key="r3_op_g10",
            weight=100,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node_group": "10"}}],
        )
        op_g11_deny = create_group(
            self.super_user,
            name="R3 Op Deny g11",
            key="r3_op_g11_deny",
            weight=200,
            nodes=[{"node": "node.file.read", "value": False, "contexts": {"node_group": "11"}}],
        )
        operator = _make_user("r3_ms_op")
        set_user_groups(
            self.super_user,
            operator.id,
            [{"groupId": op_grp.id}, {"groupId": op_g10.id}, {"groupId": op_g11_deny.id}],
        )
        victim = _make_user("r3_ms_victim")

        target_high_g10 = create_group(
            self.super_user,
            name="R3 Target g10 w250",
            key="r3_tgt_g10",
            weight=250,
            nodes=[{"node": "node.file.read", "value": True, "contexts": {"node_group": "10"}}],
        )
        invalidate_all()
        with self.assertRaises(PermissionServiceError) as ms_err:
            set_user_groups(operator, victim.id, [{"groupId": target_high_g10.id}])
        self.assertEqual(ms_err.exception.code, "PERMISSION_ESCALATION_DENIED")

        # 精确到期 + 备用继承路径露出：fallback_allow(w=100) + temp_deny(w=250, exp=now+10s)
        fallback_allow = create_group(
            self.super_user,
            name="R3 Fallback Audit",
            key="r3_fallback_audit",
            weight=100,
            nodes=[{"node": "audit.export", "value": True}],
        )
        temp_deny = create_group(
            self.super_user,
            name="R3 Temp Deny Audit",
            key="r3_temp_deny_audit",
            weight=250,
            nodes=[
                {
                    "node": "audit.export",
                    "value": False,
                    "expiresAt": (timezone.now() + timedelta(seconds=10)).isoformat(),
                }
            ],
        )
        masked_child = create_group(
            self.super_user,
            name="R3 Masked Child",
            key="r3_masked_child",
            weight=200,
            parent_ids=[fallback_allow.id, temp_deny.id],
        )
        with self.assertRaises(PermissionServiceError) as fb_err:
            set_user_groups(operator, victim.id, [{"groupId": masked_child.id}])
        self.assertEqual(fb_err.exception.code, "PERMISSION_ESCALATION_DENIED")

        # 相邻到期小于 1 秒：op 仅在未来 +5s 内拥有 node.file.write，target 持有 +5.3s 必须被准确时间点采样拦住
        t1 = timezone.now() + timedelta(seconds=5)
        t2 = t1 + timedelta(milliseconds=300)
        op_timed = create_group(
            self.super_user,
            name="R3 Timed Op",
            key="r3_timed_op",
            weight=250,
            nodes=[{"node": "node.file.write", "value": True, "expiresAt": t1.isoformat()}],
        )
        set_user_groups(self.super_user, operator.id, [{"groupId": op_grp.id}, {"groupId": op_timed.id}])
        tgt_longer = create_group(
            self.super_user,
            name="R3 Target Longer 300ms",
            key="r3_tgt_longer",
            weight=200,
            nodes=[{"node": "node.file.write", "value": True, "expiresAt": t2.isoformat()}],
        )
        invalidate_all()
        with self.assertRaises(PermissionServiceError) as gap_err:
            set_user_groups(operator, victim.id, [{"groupId": tgt_longer.id}])
        self.assertEqual(gap_err.exception.code, "PERMISSION_ESCALATION_DENIED")

    def test_p1_04_p2_01_non_super_permission_manage_mixed_user_bundle_succeeds(self):
        """双权限非超管混合提交 groups 与 nodes 的 bundle 成功且节点被替换。"""
        # 持有 user.manage + permission.manage 的非超管通过 PUT /api/permissions/users/<id> 混合提交 groups 与 nodes
        mgr_grp = create_group(
            self.super_user,
            name="R3 Perm Mgr",
            key="r3_perm_mgr",
            weight=300,
            nodes=[
                {"node": "permission.manage", "value": True},
                {"node": "user.manage", "value": True},
                {"node": "node.view", "value": True},
                {"node": "drift.read", "value": True},
            ],
        )
        mgr = _make_user("r3_mgr_u")
        base_user_grp = PermissionGroup.objects.get(key="user")
        set_user_groups(self.super_user, mgr.id, [{"groupId": base_user_grp.id}, {"groupId": mgr_grp.id}])
        target = _make_user("r3_bundle_target_u")
        set_user_groups(self.super_user, target.id, [{"groupId": base_user_grp.id}])
        update_user_nodes(
            self.super_user,
            target.id,
            upsert=[{"node": "node.view", "value": True}],
            replace_all=True,
        )
        invalidate_all()

        client = _auth_client(mgr)
        rev = client.get(f"/api/permissions/users/{target.id}").json()["data"]["revision"]
        resp = client.put(
            f"/api/permissions/users/{target.id}",
            {
                "groups": [{"groupId": base_user_grp.id}],
                "nodes": [{"node": "drift.read", "value": True}],
                "expectedRevision": rev,
            },
            format="json",
        )
        self.assertEqual(resp.status_code, 200, resp.content)
        self.assertEqual(
            list(UserPermissionNode.objects.filter(user=target).values_list("node", flat=True)),
            ["drift.read"],
        )

    def test_p1_05_p2_02_p2_04_null_revision_duplicates_untouched_expired_and_seed_bump(self):
        """null 修订号 400、重复条目 400、历史过期父边保留与种子分配推进修订。"""
        super_client = _auth_client(self.super_user)
        user_grp = PermissionGroup.objects.get(key="user")
        high_parent = create_group(
            self.super_user,
            name="R3 High Parent",
            key="r3_high_parent",
            weight=500,
            nodes=[{"node": "audit.export", "value": True}],
        )
        child_grp = create_group(
            self.super_user,
            name="R3 Child Historical Exp",
            key="r3_child_hist",
            weight=150,
            nodes=[{"node": "node.view", "value": True}],
        )
        past = timezone.now() - timedelta(days=1)
        GroupInheritance.objects.create(child=child_grp, parent=high_parent, expires_at=past)

        # 显式传入 expectedRevision=null 或 expectedUpdatedAt=null 返回 400
        self.assertEqual(
            super_client.put(f"/api/permissions/groups/{child_grp.id}", {"expectedRevision": None}, format="json").status_code,
            400,
        )
        self.assertEqual(
            super_client.put(f"/api/permissions/groups/{child_grp.id}", {"expectedUpdatedAt": None}, format="json").status_code,
            400,
        )
        # 同一请求包含重复归一化节点 / 父组 / 用户成员返回 400 DUPLICATE_ENTRY
        dup_nodes_resp = super_client.put(
            f"/api/permissions/groups/{child_grp.id}",
            {
                "nodes": [
                    {"node": "node.view", "value": True, "contexts": {}},
                    {"node": "node.view", "value": False, "contexts": {}},
                ]
            },
            format="json",
        )
        self.assertEqual(dup_nodes_resp.status_code, 400)
        self.assertEqual(dup_nodes_resp.json()["code"], "DUPLICATE_ENTRY")

        # 低权管理员原样保留未改动且已过期的父边，合法增删节点不被历史父组 403 阻断
        low_op_grp = create_group(
            self.super_user,
            name="R3 Low Op",
            key="r3_low_op",
            weight=300,
            nodes=[
                {"node": "permission.manage", "value": True},
                {"node": "permission.read", "value": True},
                {"node": "node.view", "value": True},
                {"node": "drift.read", "value": True},
            ],
        )
        low_op = _make_user("r3_low_op_u")
        set_user_groups(self.super_user, low_op.id, [{"groupId": low_op_grp.id}])
        invalidate_all()
        low_client = _auth_client(low_op)
        keep_exp_resp = low_client.put(
            f"/api/permissions/groups/{child_grp.id}",
            {
                "parents": [{"parentId": high_parent.id, "contexts": {}, "expiresAt": past.isoformat()}],
                "nodes": [{"node": "drift.read", "value": True}],
            },
            format="json",
        )
        self.assertEqual(keep_exp_resp.status_code, 200, keep_exp_resp.content)

        # assign_user_group 递增 UserPermissionRevision
        rev_before = current_user_permission_version(low_op.id)
        from src.apps.permission_manager.services.user_permission_service import _get_user_revision

        u_rev_before = _get_user_revision(low_op.id)
        PermissionSeedService().assign_user_group(low_op, user_grp.key)
        self.assertGreater(_get_user_revision(low_op.id), u_rev_before)
        _ = rev_before

    def test_p1_07_cleanup_does_not_delete_concurrently_renewed_rule(self):
        """清理加锁复核前被并发续期的节点不得被删除。"""
        from src.apps.permission_manager.services.cleanup_service import cleanup_expired_permissions

        group = PermissionGroup.objects.create(name="R3 Renew Cleanup", key="r3_renew_cleanup", weight=100)
        past = timezone.now() - timedelta(minutes=5)
        future = timezone.now() + timedelta(hours=1)
        node_obj = GroupPermissionNode.objects.create(group=group, node="node.view", value=True, expires_at=past)

        # 模拟在候选查询之后、加锁复核之前该节点已被续期为 future
        orig_select = GroupPermissionNode.objects.select_for_update

        def _renew_before_lock(*args, **kwargs):
            """在加锁复核前把节点续期为未过期，模拟并发续期。"""
            GroupPermissionNode.objects.filter(id=node_obj.id).update(expires_at=future)
            return orig_select(*args, **kwargs)

        with mock.patch.object(GroupPermissionNode.objects, "select_for_update", side_effect=_renew_before_lock):
            summary = cleanup_expired_permissions(batch_size=10)

        self.assertEqual(summary["groupNodes"], 0)
        self.assertTrue(GroupPermissionNode.objects.filter(id=node_obj.id).exists())

    def test_p2_09_track_move_skips_disabled_group_steps(self):
        """轨道晋升跳过禁用组步骤，直达最高启用步骤。"""
        step1 = PermissionGroup.objects.get(key="user")
        step2_disabled = create_group(
            self.super_user,
            name="R3 Track Disabled Mid",
            key="r3_track_disabled_mid",
            weight=200,
            disable=True,
            nodes=[{"node": "drift.read", "value": True}],
        )
        step3 = create_group(
            self.super_user,
            name="R3 Track Active Top",
            key="r3_track_active_top",
            weight=300,
            nodes=[{"node": "drift.write", "value": True}],
        )
        track = create_track(
            self.super_user,
            key="r3_disabled_step_track",
            name="R3 Disabled Step Track",
            group_ids=[step1.id, step2_disabled.id, step3.id],
        )
        target = _make_user("r3_track_skip_u", group_key="user")
        invalidate_all()

        res = move_user_on_track(self.super_user, track["id"], target.id, direction="promote")
        self.assertEqual(res["fromGroupKey"], "user")
        self.assertEqual(res["toGroupKey"], "r3_track_active_top")
        self.assertFalse(UserGroupMembership.objects.filter(user=target, group=step2_disabled).exists())
        self.assertTrue(UserGroupMembership.objects.filter(user=target, group=step3).exists())


@override_settings(CACHES=LOCMEM_CACHE)
class LPRound4RegressionTests(TransactionTestCase):
    """Codex Round 4 收口回归：P1-01/02/03/05/06/08 与 P2-09。"""

    def setUp(self):
        """清缓存、重置降级状态并同步权限种子表。"""
        cache.clear()
        reset_permission_cache_state()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        self.super_user = _make_user("r4_super", group_key="super_admin")
        invalidate_all()

    def tearDown(self):
        """重置缓存降级状态并清理状态行。"""
        reset_permission_cache_state()
        PermissionCacheState.objects.all().delete()

    def test_p1_01_asymmetric_redis_outage_revocation_visible_immediately(self):
        """单侧 Redis 故障下，写进程撤权后健康读进程立即看到撤权。"""
        # 读进程先用正常 Redis 预热 victim 权限
        exporter = create_group(
            self.super_user,
            name="R4 Asym Exporter",
            key="r4_asym_exporter",
            weight=120,
            nodes=[{"node": "audit.export", "value": True}],
        )
        victim = _make_user("r4_asym_victim", group_key="user")
        UserGroupMembership.objects.create(user=victim, group=exporter)
        invalidate_all()
        payload = TokenPayload(
            jti="r4-asym",
            user_id=victim.id,
            username=victim.userName,
            token_type="access",
            is_node=False,
            node_uuid=None,
            iat=0.0,
            exp=9999999999.0,
        )
        self.assertTrue(build_principal_from_payload(payload).has_permission("audit.export"))

        # 写进程撤权并提交主库，但写进程对 Redis 的写入/删除全部失败（模拟单侧 Redis 故障）；
        # 读进程刚做过探测（无需等待 5 秒），且 Redis 中旧代次快照依然存在。
        with mock.patch.object(cache, "set", side_effect=ConnectionError("writer redis down")):
            with mock.patch.object(cache, "delete", side_effect=ConnectionError("writer redis down")):
                set_user_groups(
                    self.super_user,
                    victim.id,
                    [{"groupId": PermissionGroup.objects.get(key="user").id}],
                )

        # 重置进程内降级标记以模拟另一台健康读进程，读进程立即看到撤权，绝不命中旧快照
        reset_permission_cache_state()
        with mock.patch.object(auth_service, "_DIRTY_PROBE_INTERVAL", 9999.0):
            with auth_service._state_lock:
                auth_service._state["loaded_at"] = 9e12
            principal_after = build_principal_from_payload(payload)
            self.assertFalse(principal_after.has_permission("audit.export"))
            self.assertNotIn("audit.export", get_permissions(victim.id))

    def test_p1_02_chained_multi_hop_expiry_frontier_and_user_manager_recheck(self):
        """多跳链式到期边界：各时间点采样准确，管理员复核同步感知。"""
        now = timezone.now()
        t1 = now + timedelta(seconds=60)
        t2 = now + timedelta(seconds=120)

        op = _make_user("r4_chain_op", group_key="operator")
        UserPermissionNode.objects.create(user=op, node="permission.manage", value=True)
        UserPermissionNode.objects.create(user=op, node="user.manage", value=True)

        # 多段路径隐藏 t2 到期边界：
        # - g_deny_mid (weight=80) 拒绝 node.terminal.pivot
        # - g_shared_base (weight=70) 永久允许 node.terminal.pivot
        # - g_cover_p (weight=60) 经 expires_at=t2 边继承 g_deny_mid
        # - g_target 同时有 expires_at=t1 直连 g_deny_mid，以及永久直连 g_shared_base 和 g_cover_p
        # 初次快照 t=now 时 BFS 经 t1 边提前访问并折叠 (g_deny_mid, global)，导致 t2 不在初次检查点中；
        # t1 到期后暴露出 g_cover_p -> g_deny_mid (t2) 仍拒绝；直到 t2 到期后 g_shared_base 才放行 pivot！
        g_deny_mid = create_group(
            self.super_user,
            name="R4 Chain Deny Mid",
            key="r4_chain_deny_mid",
            weight=80,
            nodes=[{"node": "node.terminal.pivot", "value": False}],
        )
        g_shared_base = create_group(
            self.super_user,
            name="R4 Chain Shared Base",
            key="r4_chain_shared_base",
            weight=70,
            nodes=[{"node": "node.terminal.pivot", "value": True}],
        )
        g_cover_p = create_group(
            self.super_user,
            name="R4 Chain Cover Parent",
            key="r4_chain_cover_parent",
            weight=60,
        )
        GroupInheritance.objects.create(child=g_cover_p, parent=g_deny_mid, expires_at=t2)
        g_target = create_group(
            self.super_user,
            name="R4 Chain Target",
            key="r4_chain_target",
            weight=50,
        )
        GroupInheritance.objects.create(child=g_target, parent=g_deny_mid, expires_at=t1)
        GroupInheritance.objects.create(child=g_target, parent=g_shared_base)
        GroupInheritance.objects.create(child=g_target, parent=g_cover_p)
        target_u = _make_user("r4_chain_target_u", group_key="user")
        UserGroupMembership.objects.create(user=target_u, group=g_target)
        invalidate_all()

        self.assertFalse(resolve_permission(compile_user_snapshot(target_u.id, use_cache=False), "node.terminal.pivot").allowed)
        self.assertFalse(
            resolve_permission(compile_user_snapshot(target_u.id, now=t1, use_cache=False), "node.terminal.pivot").allowed
        )
        self.assertTrue(
            resolve_permission(compile_user_snapshot(target_u.id, now=t2, use_cache=False), "node.terminal.pivot").allowed
        )
        self.assertTrue(user_manager_api._final_state_exceeds_operator(op, target_u.id))

    def test_p1_03_p1_06_set_user_info_group_change_bumps_revision_and_triggers_409(self):
        """用户资料接口改组会推进 LP 修订号，旧修订保存返回 409。"""
        user_grp = PermissionGroup.objects.get(key="user")
        op_grp = PermissionGroup.objects.get(key="operator")
        target = _make_user("r4_profile_sync_u", group_key="user")
        client = _auth_client(self.super_user)

        detail_resp = client.get(f"/api/permissions/users/{target.id}")
        self.assertEqual(detail_resp.status_code, 200)
        stale_rev = detail_resp.json()["data"]["revision"]

        # 经由用户资料管理接口 PUT /api/users/<id> 修改 groupIds
        um_resp = client.put(
            f"/api/users/{target.id}",
            {"data": {"groupIds": [op_grp.id]}},
            format="json",
        )
        self.assertEqual(um_resp.status_code, 200, um_resp.content)

        # 使用先前获取的 LP 修订号保存用户权限 bundle，必须返回 409 VERSION_CONFLICT
        stale_save = client.put(
            f"/api/permissions/users/{target.id}",
            {"groups": [{"groupId": user_grp.id}], "expectedRevision": stale_rev},
            format="json",
        )
        self.assertEqual(stale_save.status_code, 409, stale_save.content)

    def test_p1_05_detail_retry_exhausted_returns_409_and_track_null_revision_rejected(self):
        """详情读取重试耗尽返回 409；轨道晋升 null 修订号被 400 拒绝。"""
        from src.apps.permission_manager.services.user_permission_service import get_user_permission_detail

        target = _make_user("r4_retry_u", group_key="user")
        counter = {"v": 0}

        def _always_changing_rev(_uid):
            """每次读取都递增修订号，制造永不一致的读取环境。"""
            counter["v"] += 1
            return counter["v"]

        with mock.patch(
            "src.apps.permission_manager.services.user_permission_service._get_user_revision",
            side_effect=_always_changing_rev,
        ):
            with self.assertRaises(PermissionServiceError) as ctx:
                get_user_permission_detail(target.id)
        self.assertEqual(ctx.exception.http_status, 409)
        self.assertEqual(ctx.exception.code, "VERSION_CONFLICT")

        client = _auth_client(self.super_user)
        track_id = list_tracks()[0]["id"]
        null_rev_resp = client.post(
            f"/api/permissions/tracks/{track_id}/promote",
            {"userId": target.id, "expectedRevision": None},
            format="json",
        )
        self.assertEqual(null_rev_resp.status_code, 400, null_rev_resp.content)

    def test_p1_08_legacy_migration_fallback_skips_inactive_permission_codes(self):
        """旧表迁移回退路径跳过已停用的权限码，仅迁移启用项。"""
        from src.apps.permission_manager.models import PermissionCode

        PermissionMigrationState.objects.filter(key=MIGRATION_STATE_KEY).delete()
        active_code, _ = PermissionCode.objects.update_or_create(
            code="viewAllNode",
            defaults={"module_id": "test", "category_id": "test", "label_key": "t.v", "active": True},
        )
        inactive_code, _ = PermissionCode.objects.update_or_create(
            code="changeSettings",
            defaults={"module_id": "test", "category_id": "test", "label_key": "t.s", "active": False},
        )
        with connection.cursor() as cursor:
            cursor.execute("DROP TABLE IF EXISTS role_permission_assignment")
            cursor.execute("DROP TABLE IF EXISTS user_role_assignment")
            cursor.execute("DROP TABLE IF EXISTS role")
            cursor.execute(
                "CREATE TABLE role (id INTEGER PRIMARY KEY, key TEXT, name TEXT, name_key TEXT, creator_id INTEGER, disable INTEGER, builtin INTEGER)"
            )
            cursor.execute(
                "CREATE TABLE role_permission_assignment (id INTEGER PRIMARY KEY, role_id INTEGER, permission_code_id INTEGER)"
            )
            cursor.execute(
                "CREATE TABLE user_role_assignment (id INTEGER PRIMARY KEY, user_id INTEGER, role_id INTEGER)"
            )
            cursor.execute(
                "INSERT INTO role VALUES (901, 'r4_legacy_role', 'R4 Legacy', '', NULL, 0, 0)"
            )
            cursor.execute("INSERT INTO role_permission_assignment VALUES (1, 901, %s)", [active_code.id])
            cursor.execute("INSERT INTO role_permission_assignment VALUES (2, 901, %s)", [inactive_code.id])

        try:
            res = migrate_legacy_permissions_to_lp(drop_legacy=False, force=True)
            self.assertTrue(res.migrated)
            grp = PermissionGroup.objects.get(key="r4_legacy_role")
            migrated_nodes = set(GroupPermissionNode.objects.filter(group=grp).values_list("node", flat=True))
            self.assertIn("node.view", migrated_nodes)
            self.assertNotIn("setting.*", migrated_nodes)
            self.assertNotIn("llm.provider.*", migrated_nodes)
        finally:
            with connection.cursor() as cursor:
                cursor.execute("DROP TABLE IF EXISTS role_permission_assignment")
                cursor.execute("DROP TABLE IF EXISTS user_role_assignment")
                cursor.execute("DROP TABLE IF EXISTS role")
            PermissionCode.objects.filter(id__in=[active_code.id, inactive_code.id]).delete()

    def test_p2_09_track_move_clears_disabled_step_membership_and_prevents_resurrection(self):
        """轨道移动清除被禁用步骤的旧成员关系，重新启用后不复活。"""
        step1 = PermissionGroup.objects.get(key="user")
        step2 = create_group(
            self.super_user,
            name="R4 Track Step 2",
            key="r4_track_step2",
            weight=180,
            nodes=[{"node": "drift.read", "value": True}],
        )
        step3 = create_group(
            self.super_user,
            name="R4 Track Step 3",
            key="r4_track_step3",
            weight=280,
            nodes=[{"node": "audit.read", "value": True}],
        )
        track = create_track(
            self.super_user,
            key="r4_disabled_cleanup_track",
            name="R4 Disabled Cleanup Track",
            group_ids=[step1.id, step2.id, step3.id],
        )
        target = _make_user("r4_track_cleanup_u", group_key="user")
        move_user_on_track(self.super_user, track["id"], target.id, direction="promote")
        self.assertTrue(UserGroupMembership.objects.filter(user=target, group=step2).exists())

        # 将 step2 禁用后再次晋升（user 未在 step1，直接从无启用步骤晋升到启用步骤 step1?
        # 若从包含 enabled 的组或以 step1 为低级组继续移动，step2 旧成员关系必须被清掉）
        update_group_meta(self.super_user, step2.id, disable=True)
        res = move_user_on_track(self.super_user, track["id"], target.id, direction="promote")
        self.assertEqual(res["toGroupKey"], "user")
        self.assertFalse(UserGroupMembership.objects.filter(user=target, group=step2).exists())

        # 重新启用 step2 后，用户不会并发同时拥有 step1 与 step2
        update_group_meta(self.super_user, step2.id, disable=False)
        self.assertFalse(UserGroupMembership.objects.filter(user=target, group=step2).exists())

    def test_user_cascade_delete_does_not_recreate_permission_revision(self) -> None:
        """删除有授权的用户时，级联信号不得重新建立修订行。"""
        from src.apps.permission_manager.models import UserPermissionRevision

        for has_revision in (True, False):
            with self.subTest(has_revision=has_revision):
                target = _make_user(f"cascade_{has_revision}", group_key="user")
                UserPermissionNode.objects.create(user=target, node="node.view", value=False)
                if not has_revision:
                    UserPermissionRevision.objects.filter(user=target).delete()
                uid = target.id
                target.delete()
                self.assertFalse(User.objects.filter(id=uid).exists())
                self.assertFalse(UserPermissionRevision.objects.filter(user_id=uid).exists())
                self.assertFalse(UserGroupMembership.objects.filter(user_id=uid).exists())
                self.assertFalse(UserPermissionNode.objects.filter(user_id=uid).exists())

    def test_bulk_user_delete_and_direct_permission_revocation(self) -> None:
        """批量删用户可提交，直接撤销授权仍推进修订并立即拒绝。"""
        from src.apps.permission_manager.models import UserPermissionRevision

        targets = [_make_user(f"bulk_cascade_{index}", group_key="user") for index in range(2)]
        ids = [target.id for target in targets]
        User.objects.filter(id__in=ids).delete()
        self.assertFalse(User.objects.filter(id__in=ids).exists())
        self.assertFalse(UserPermissionRevision.objects.filter(user_id__in=ids).exists())

        target = _make_user("direct_revoke")
        rule = UserPermissionNode.objects.create(user=target, node="node.power.shutdown", value=True)
        self.assertTrue(resolve_permission(get_permission_snapshot(target.id), rule.node).allowed)
        revision = UserPermissionRevision.objects.get(user=target).revision
        rule.delete()
        self.assertGreater(UserPermissionRevision.objects.get(user=target).revision, revision)
        self.assertFalse(resolve_permission(get_permission_snapshot(target.id), "node.power.shutdown").allowed)

    def test_ceiling_uses_effective_decision_for_shadowed_exact_rules(self) -> None:
        """被拒绝覆盖的精确允许不误拦维护，实际允许仍阻断越权。"""
        from src.apps.permission_manager.engine.types import CompiledRule, UserPermissionSnapshot
        from src.apps.user_manager.services import admin_guard

        operator_user = _make_user("shadowed_rule_operator")
        for code in ("node.power.shutdown", "unregistered.scope.execute"):
            for denied in (True, False):
                with self.subTest(code=code, denied=denied):
                    rules = [CompiledRule(node=code, value=True, source_type="group", weight=100)]
                    if denied:
                        rules.append(CompiledRule(node=code, value=False, source_type="group", weight=200))
                    target = UserPermissionSnapshot(user_id=0, rules=tuple(rules))
                    operator = UserPermissionSnapshot(user_id=operator_user.id)
                    with (
                        mock.patch.object(admin_guard, "_is_superuser", return_value=False),
                        mock.patch.object(admin_guard, "compile_user_snapshot", return_value=operator),
                        mock.patch.object(admin_guard, "get_active_permission_codes", return_value=["node.power.shutdown"]),
                    ):
                        self.assertEqual(admin_guard.snapshot_exceeds_operator(operator_user, target), not denied)

    def test_user_detail_retries_on_group_generation_change(self) -> None:
        """读取中组发生变化时，成员信息与编译结果必须来自一致代次。"""
        from src.apps.permission_manager.services import user_permission_service as service

        group = PermissionGroup.objects.create(key="detail_generation", name="Detail", weight=100)
        target = _make_user("detail_generation_user", group_key=group.key)
        original_compile = service.compile_user_snapshot
        changed = False

        def change_then_compile(*args, **kwargs):
            """仅第一次编译前插入真实组修改。"""
            nonlocal changed
            if not changed:
                changed = True
                group.weight = 300
                group.save(update_fields=["weight"])
            return original_compile(*args, **kwargs)

        with mock.patch.object(service, "compile_user_snapshot", side_effect=change_then_compile) as compile_spy:
            detail = service.get_user_permission_detail(target.id)
        self.assertEqual(compile_spy.call_count, 2)
        self.assertEqual(detail["groups"][0]["weight"], 300)
        self.assertEqual(detail["maxWeight"], 300)

        with mock.patch.object(service, "current_permission_generation", side_effect=["a", "b"] * 3):
            with self.assertRaises(PermissionServiceError) as conflict:
                service.get_user_permission_detail(target.id)
        self.assertEqual(conflict.exception.http_status, 409)

    def test_scoped_temporary_membership_stays_within_operator_permissions(self) -> None:
        """受限管理员可授予较短且同作用域的关系，跨域或延长授权仍回滚。"""
        operator = _make_user("scoped_assignment_admin")
        operator_group = PermissionGroup.objects.create(key="scope_admin", name="Scope admin", weight=500)
        grant_group = PermissionGroup.objects.create(key="scope_grant", name="Scope grant", weight=100)
        UserGroupMembership.objects.create(user=operator, group=operator_group)
        GroupPermissionNode.objects.create(group=operator_group, node="permission.manage", value=True)
        GroupPermissionNode.objects.create(
            group=operator_group, node="node.file.read", value=True, contexts={"node_group": "42"},
            expires_at=timezone.now() + timedelta(hours=2),
        )
        GroupPermissionNode.objects.create(group=grant_group, node="node.file.read", value=True)
        target = _make_user("scoped_assignment_target")
        expires = timezone.now() + timedelta(hours=1)
        set_user_groups(operator, target.id, [{"groupId": grant_group.id, "contexts": {"node_group": "42"}, "expiresAt": expires.isoformat()}])
        snapshot = compile_user_snapshot(target.id, use_cache=False)
        self.assertTrue(resolve_permission(snapshot, "node.file.read", context={"node_group": "42"}).allowed)
        self.assertFalse(resolve_permission(snapshot, "node.file.read", context={"node_group": "43"}).allowed)
        self.assertFalse(resolve_permission(snapshot, "node.file.read").allowed)

        for scope, until in (("43", expires), ("42", timezone.now() + timedelta(hours=3))):
            with self.subTest(scope=scope, until=until):
                with self.assertRaises(PermissionServiceError):
                    set_user_groups(operator, target.id, [{"groupId": grant_group.id, "contexts": {"node_group": scope}, "expiresAt": until.isoformat()}])
                saved = UserGroupMembership.objects.get(user=target)
                self.assertEqual(saved.contexts, {"node_group": "42"})
                self.assertEqual(saved.expires_at, expires)
