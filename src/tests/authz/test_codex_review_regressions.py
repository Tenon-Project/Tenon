"""Codex 复查发现（R01–R25）的端到端与安全回归测试。"""
from __future__ import annotations

import asyncio
import json
import uuid
from unittest.mock import patch

from django.test import Client, TestCase, override_settings
from django.utils import timezone

from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolOutcome, ToolSpec
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.modes import check_tool_resource_permission
from src.apps.agent.tools.plugin_tools import _spec_from_operation
from src.apps.core.authz.resource import (
    default_resource_authz_service,
    invalidate_resource_authz_cache,
)
from src.apps.core.authz.resource.migration import (
    migrate_legacy_group_policies_to_resource_grants,
)
from src.apps.core.authz.service import AuthorizationDenied
from src.apps.group.manager.models import (
    GroupAccessPolicy,
    NodeGroupMembership,
    Node_Group,
)
from src.apps.node_manager.models import Node, Node_Tag
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionGroup,
    ResourceGrant,
    ResourceRoleTemplate,
    UserGroupMembership,
)
from src.apps.plugin.core.invocation import (
    InvocationContextManager,
    create_invocation_context,
)
from src.apps.plugin.core.port_adapters import CommandPortAdapter
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.core.resource_guard import PluginResourceGuard
from src.apps.plugin.ports.command import ActorContext
from src.apps.setting.models import Settings
from src.apps.user_manager.models import User
from src.plugin_sdk.authz import (
    require_group_permission,
    require_node_permission,
    require_nodes_permission,
    require_permission,
)
from src.util.jwtUtils import generate_access_token


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
class CodexReviewRegressionsTest(TestCase):
    """Codex 复查问题（R01–R25）对应的端到端与安全回归用例集合。"""

    def setUp(self):
        """构建管理员、两个普通用户、节点、集群与角色模板等基础夹具。"""
        self.admin = User.objects.create(
            userName="codex_admin",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="codex_admin@example.com",
        )
        super_grp, _ = PermissionGroup.objects.get_or_create(
            key="super_admin",
            defaults={"name": "super_admin", "weight": 1000},
        )
        GroupPermissionNode.objects.get_or_create(group=super_grp, node="*", defaults={"value": True})
        UserGroupMembership.objects.get_or_create(user=self.admin, group=super_grp)
        self.user_a = User.objects.create(
            userName="codex_user_a",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="codex_user_a@example.com",
        )
        self.user_b = User.objects.create(
            userName="codex_user_b",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="codex_user_b@example.com",
        )

        self.node_1 = Node.objects.create(
            name="codex-node-1",
            description="",
            token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex,
            creator=self.admin,
        )
        self.node_2 = Node.objects.create(
            name="codex-node-2",
            description="",
            token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex,
            creator=self.admin,
        )
        self.group_1 = Node_Group.objects.create(
            name="codex-group-1",
            description="",
            leader=self.admin,
        )
        NodeGroupMembership.objects.create(node=self.node_1, group=self.group_1, primary=True)

        self.tpl_viewer, _ = ResourceRoleTemplate.objects.update_or_create(
            key="node_viewer",
            defaults={
                "name": "节点只读",
                "scope_kind": "node",
                "permission_codes": ["node.view", "node.telemetry.read"],
            },
        )
        self.tpl_admin, _ = ResourceRoleTemplate.objects.update_or_create(
            key="node_admin",
            defaults={
                "name": "节点管理员",
                "scope_kind": "node",
                "permission_codes": [
                    "node.view",
                    "node.terminal.connect",
                    "node.access.manage",
                    "node.docker.read",
                    "node.docker.write",
                ],
            },
        )
        invalidate_resource_authz_cache(immediate=True)

    # ── R01 + R20: 插件防 user_id 伪造 & 后台 source 属性 ────────────────────

    def test_r01_command_port_rejects_spoofed_user_id(self):
        """R01: 插件调用 CommandPortAdapter 时禁止自报/伪造其他 user_id（如超管）。"""
        adapter = CommandPortAdapter()
        ctx = create_invocation_context(
            caller_plugin_id="test_plugin",
            target_plugin_id="test_plugin",
            capability="command.execute",
            callable_name="run",
            actor_user_id=self.user_a.id,
        )
        with InvocationContextManager(ctx):
            with self.assertRaises(PermissionError):
                adapter._check_node_access(
                    ActorContext(user_id=self.admin.id, is_superuser=True),
                    str(self.node_1.uuid),
                    plugin_id="test_plugin",
                )

    def test_r20_background_worker_source_allowed_with_capability_and_disabled_user_denied(self):
        """R20: PluginResourceGuard 使用 identity.source 放行后台任务，但禁用用户永不回退后台放行。"""
        bg_ctx = create_invocation_context(
            caller_plugin_id="test_plugin",
            target_plugin_id="test_plugin",
            capability="plugin.worker",
            callable_name="bg_job",
            actor_user_id=None,
        )
        with InvocationContextManager(bg_ctx):
            res = PluginResourceGuard.authorize_node(
                "test_plugin",
                str(self.node_1.uuid),
                "node.view",
                plugin_capabilities=("command.execute",),
                background_capability="command.execute",
            )
            self.assertIsNone(res)

        # 禁用用户即使在 worker source 下也必须 fail-closed
        self.user_b.disable = True
        self.user_b.save(update_fields=["disable"])
        disabled_ctx = create_invocation_context(
            caller_plugin_id="test_plugin",
            target_plugin_id="test_plugin",
            capability="plugin.worker",
            callable_name="disabled_job",
            actor_user_id=self.user_b.id,
        )
        with InvocationContextManager(disabled_ctx):
            with self.assertRaises(AuthorizationDenied):
                PluginResourceGuard.authorize_node(
                    "test_plugin",
                    str(self.node_1.uuid),
                    "node.view",
                    plugin_capabilities=("command.execute",),
                    background_capability="command.execute",
                )

    # ── R05: 插件路由 resource_scope 透传 ────────────────────────────────────

    def test_r05_registry_preserves_resource_scope_and_param(self):
        """R05: PluginRegistry.register_api_route 保留 resource_scope 与 resource_param。"""
        reg = PluginRegistry()
        reg.register_api_route(
            "demo_plugin",
            "/nodes/<str:target_node>/status",
            lambda req, **kw: {"ok": True},
            methods=["GET"],
            required_permission="node.view",
            resource_scope="node",
            resource_param="target_node",
        )
        routes = reg.get_all_api_routes().get("demo_plugin") or []
        matched = [r for r in routes if "nodes/<str:target_node>/status" in str(r.get("path") or "")]
        self.assertEqual(len(matched), 1)
        self.assertEqual(matched[0]["resource_scope"], "node")
        self.assertEqual(matched[0]["resource_param"], "target_node")

    # ── R06: SDK 装饰器缺 ctx 时 fail-closed & 支持 async ────────────────────

    def test_r06_sdk_decorators_fail_closed_and_support_async(self):
        """R06: SDK 鉴权装饰器缺少 ctx 时直接抛 PermissionError，且支持 async 函数。"""
        @require_permission("node.view")
        def sync_fn(req):
            """同步被测函数：缺少 ctx 时应被装饰器拒绝。"""
            return "ok"

        @require_node_permission("node.view")
        async def async_node_fn(node_uuid: str, ctx=None):
            """异步被测函数：验证装饰器对 async 的支持。"""
            return node_uuid

        @require_group_permission("cluster.group.read")
        def group_fn(group_id: str):
            """集群权限被测函数：缺少 ctx 时应被拒绝。"""
            return group_id

        @require_nodes_permission("node.view", mode="filter")
        def batch_fn(node_uuids: list[str]):
            """批量节点被测函数：缺少 ctx 时应被拒绝。"""
            return node_uuids

        with self.assertRaises(PermissionError):
            sync_fn(object())
        with self.assertRaises(PermissionError):
            asyncio.run(async_node_fn(node_uuid=str(self.node_1.uuid)))
        with self.assertRaises(PermissionError):
            group_fn(group_id="1")
        with self.assertRaises(PermissionError):
            batch_fn(node_uuids=[str(self.node_1.uuid)])

        with self.assertRaises(ValueError):
            require_nodes_permission("node.view", mode="invalid")  # type: ignore[arg-type]

        class _FakeAuthz:
            """记录鉴权调用的假授权对象。"""

            def __init__(self):
                """初始化调用记录列表。"""
                self.called = []

            def require_node(self, node_uuid: str, perm: str):
                """记录一次单节点鉴权请求。"""
                self.called.append((node_uuid, perm))

        class _FakeCtx:
            """携带假授权器的最小调用上下文。"""

            def __init__(self):
                """组装假授权器与节点容器。"""
                self.authz = _FakeAuthz()
                self.nodes = object()

        fake_ctx = _FakeCtx()
        out = asyncio.run(async_node_fn(node_uuid=str(self.node_1.uuid), ctx=fake_ctx))
        self.assertEqual(out, str(self.node_1.uuid))
        self.assertEqual(fake_ctx.authz.called, [(str(self.node_1.uuid), "node.view")])

    # ── R07 + R08: Agent gate 接入 + plugin_tools 透传 + MCP 跨类型收口 ─────

    def test_r07_plugin_tool_projection_and_agent_gate_denies_unauthorized_node(self):
        """R07: plugin_tools 保留 resource_scope/param，且 Agent execute_tool 拦截无权节点。"""
        spec = _spec_from_operation(
            "demo_plugin",
            "invoke_operation",
            {
                "operation_id": "demo.inspect",
                "description": "inspect",
                "risk_level": "read",
                "required_permission": "node.view",
                "resource_scope": "node",
                "resource_param": "node_uuid",
                "parameters_schema": {
                    "type": "object",
                    "properties": {"node_uuid": {"type": "string"}},
                    "required": ["node_uuid"],
                },
            },
        )
        self.assertEqual(spec.resource_scope, "node")
        self.assertEqual(spec.resource_param, "node_uuid")

        # 构造真实可执行 ToolSpec，通过 gate.execute_tool 验证无权用户被直接拒绝
        called = []
        guarded_spec = ToolSpec(
            name="test.node_read",
            description="read node",
            parameters_schema={
                "type": "object",
                "properties": {"node_uuid": {"type": "string"}},
                "required": ["node_uuid"],
            },
            risk_level=RiskLevel.READ,
            required_permission="node.view",
            resource_scope="node",
            resource_param="node_uuid",
            handler=lambda args, ctx: (called.append(args) or {"ok": True}),
        )
        from asgiref.sync import async_to_sync

        context = ToolContext(user=self.user_a, user_id=self.user_a.id, run_id="run-1", session_id="sess-1")
        with patch("src.apps.agent.tools.gate._settle_audit", return_value=None):
            res = async_to_sync(execute_tool)(guarded_spec, {"node_uuid": str(self.node_1.uuid)}, context)
        self.assertEqual(res.outcome, ToolOutcome.DENIED)
        self.assertEqual(called, [])

    def test_r08_mcp_scope_restrictions_fail_closed_cross_type_and_missing_param(self):
        """R08: API Key 限制仅节点时拒绝集群操作；声明 resource_scope 缺参数 fail-closed；支持 tag_ids。"""
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=self.tpl_viewer,
        )
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node_group",
            scope_id=str(self.group_1.id),
            effect="allow",
            permission_codes=["cluster.group.read"],
        )
        invalidate_resource_authz_cache(immediate=True)

        node_spec = ToolSpec(
            name="test.node",
            description="node",
            parameters_schema={"type": "object"},
            risk_level=RiskLevel.READ,
            required_permission="node.view",
            resource_scope="node",
            resource_param="node_uuid",
        )
        # 声明了 resource_scope 但未传参数 -> fail-closed
        ok, _ = check_tool_resource_permission(node_spec, {}, self.user_a)
        self.assertFalse(ok)

        # 仅限制了 node_uuids 的 API Key 试图操作集群 -> 跨类型必须拒绝
        group_spec = ToolSpec(
            name="test.group",
            description="group",
            parameters_schema={"type": "object"},
            risk_level=RiskLevel.READ,
            required_permission="cluster.group.read",
            resource_scope="node_group",
            resource_param="group_id",
        )
        ok, _ = check_tool_resource_permission(
            group_spec,
            {"group_id": str(self.group_1.id)},
            self.user_a,
            api_key_scope_restrictions={"node_uuids": [str(self.node_1.uuid)]},
        )
        self.assertFalse(ok)

        # tag_ids 白名单允许拥有该标签的节点
        tag = Node_Tag.objects.create(tag_name="prod-r08")
        self.node_1.tags.add(tag)
        ok, _ = check_tool_resource_permission(
            node_spec,
            {"node_uuid": str(self.node_1.uuid)},
            self.user_a,
            api_key_scope_restrictions={"tag_ids": [tag.id]},
        )
        self.assertTrue(ok)

    # ── R11 + R21 + R25: 真实 JWT Bearer HTTP API 测试 ──────────────────────

    def test_r11_r21_r25_http_resource_grant_crud_with_real_jwt(self):
        """R11/R21/R25: 真实 JWT Bearer 认证下 POST/PATCH/DELETE 正常落库、幂等去重、严格校验。"""
        token = generate_access_token(self.admin.id, self.admin.userName)
        client = Client()
        headers = {"HTTP_AUTHORIZATION": f"Bearer {token}"}

        payload = {
            "principalType": "user",
            "principalId": self.user_a.id,
            "scopeType": "node",
            "scopeId": str(self.node_1.uuid),
            "effect": "allow",
            "roleTemplateKey": "node_viewer",
        }
        # 1. 首次创建成功且不因 SimpleUser FK 报 500
        resp1 = client.post(
            "/api/permissions/resource-grants",
            data=json.dumps(payload),
            content_type="application/json",
            **headers,
        )
        self.assertEqual(resp1.status_code, 201, resp1.content.decode("utf-8", errors="ignore"))
        body1 = resp1.json()
        self.assertTrue(body1.get("status"))
        grant_id = body1["data"]["grant"]["id"]

        # 2. 相同授权重复 POST 幂等返回同一条记录
        resp2 = client.post(
            "/api/permissions/resource-grants",
            data=json.dumps(payload),
            content_type="application/json",
            **headers,
        )
        self.assertEqual(resp2.status_code, 200)
        self.assertEqual(resp2.json()["data"]["grant"]["id"], grant_id)

        # 3. PATCH 合并校验：清空 roleTemplateKey 且 permissionCodes 为空 -> 400
        resp_bad_patch = client.patch(
            f"/api/permissions/resource-grants/{grant_id}",
            data=json.dumps({"roleTemplateKey": None, "permissionCodes": []}),
            content_type="application/json",
            **headers,
        )
        self.assertEqual(resp_bad_patch.status_code, 400)

        # 4. 非法 query 参数（未知字段）-> 400
        resp_bad_q = client.get(
            "/api/permissions/resource-grants?unknown_field=1",
            **headers,
        )
        self.assertEqual(resp_bad_q.status_code, 400)

        # 5. DELETE 成功
        resp_del = client.delete(f"/api/permissions/resource-grants/{grant_id}", **headers)
        self.assertEqual(resp_del.status_code, 200)
        self.assertFalse(ResourceGrant.objects.filter(id=grant_id).exists())

    # ── R13: 历史策略仅一次性迁移，不复活已撤销授权 ─────────────────────────

    def test_r13_legacy_migration_runs_once_and_does_not_revive_revoked_grants(self):
        """R13: 撤销迁移后的 ResourceGrant 再次调用迁移函数不会被重新复活。"""
        Settings.objects.filter(key="authz.legacy_group_policies_migrated_v1").delete()
        ResourceRoleTemplate.objects.update_or_create(
            key="cluster_operator",
            defaults={
                "name": "集群运维",
                "scope_kind": "node_group",
                "permission_codes": ["cluster.group.read", "node.view"],
            },
        )
        GroupAccessPolicy.objects.create(
            group=self.group_1,
            user=self.user_a,
        )
        first = migrate_legacy_group_policies_to_resource_grants()
        self.assertGreaterEqual(first.get("migrated_v1", 0), 1)
        ResourceGrant.objects.filter(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node_group",
            scope_id=str(self.group_1.id),
        ).delete()
        second = migrate_legacy_group_policies_to_resource_grants()
        self.assertEqual(second.get("migrated_v1", 0), 0)
        self.assertFalse(
            ResourceGrant.objects.filter(
                principal_type="user",
                principal_id=self.user_a.id,
                scope_type="node_group",
                scope_id=str(self.group_1.id),
            ).exists()
        )

    # ── R18 + R19: 列表 SQL 与单资源裁决同优先级 & 继承父组真实 weight ────────

    def test_r18_r19_sql_list_matches_single_resource_precedence_and_parent_weight(self):
        """R18/R19: 同作用域用户 allow 覆盖权限组 deny，且继承父组权重正确参与排序。"""
        child_grp = PermissionGroup.objects.create(
            key="codex_child_grp", name="codex_child_grp", weight=10
        )
        parent_grp = PermissionGroup.objects.create(
            key="codex_parent_grp", name="codex_parent_grp", weight=50
        )
        GroupInheritance.objects.create(child=child_grp, parent=parent_grp)
        UserGroupMembership.objects.create(user=self.user_a, group=child_grp)

        # 父组（高权重）在 node_1 上显式 deny
        ResourceGrant.objects.create(
            principal_type="permission_group",
            principal_id=parent_grp.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="deny",
            role_template=self.tpl_viewer,
        )
        # 子组（低权重）在 node_1 上 allow -> 应被高权重父组 deny 压过
        ResourceGrant.objects.create(
            principal_type="permission_group",
            principal_id=child_grp.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=self.tpl_viewer,
        )
        invalidate_resource_authz_cache(immediate=True)
        self.assertFalse(default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"))
        self.assertNotIn(
            self.node_1.uuid,
            list(default_resource_authz_service.filter_nodes(self.user_a, "node.view").values_list("uuid", flat=True)),
        )

        # 再加一条同作用域的用户级 allow -> 应覆盖同作用域的组 deny，且单点与列表完全一致
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=self.tpl_viewer,
        )
        invalidate_resource_authz_cache(immediate=True)
        self.assertTrue(default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"))
        self.assertIn(
            self.node_1.uuid,
            list(default_resource_authz_service.filter_nodes(self.user_a, "node.view").values_list("uuid", flat=True)),
        )

    # ── R04: node.view_all 全局查看仍遵守单节点显式 deny ────────────────────

    def test_r04_view_all_respects_explicit_node_deny_in_list(self):
        """R04: 拥有 node.view_all 的用户在单节点显式 deny 后，列表过滤必须隐藏该节点。"""
        grp = PermissionGroup.objects.create(key="codex_viewall", name="codex_viewall", weight=20)
        GroupPermissionNode.objects.create(group=grp, node="node.view_all", value=True)
        UserGroupMembership.objects.create(user=self.user_a, group=grp)
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="deny",
            role_template=self.tpl_viewer,
        )
        invalidate_resource_authz_cache(immediate=True)
        visible = set(
            default_resource_authz_service.filter_nodes(self.user_a, "node.view").values_list("uuid", flat=True)
        )
        self.assertNotIn(self.node_1.uuid, visible)
        self.assertIn(self.node_2.uuid, visible)
