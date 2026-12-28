"""端到端安全与集成测试：方案 A GroupResolver、插件 SDK 装饰器、LLM 工具资源拦截与 API Key 白名单。"""
from __future__ import annotations

import uuid

from django.core.cache import cache
from django.test import TestCase, override_settings

from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.agent.tools.modes import check_tool_resource_permission
from src.apps.core.authz.resource import (
    default_resource_authz_service,
    invalidate_resource_authz_cache,
)
from src.apps.group.manager.models import Node_Group, NodeGroupMembership
from src.apps.group.manager.services.group_resolver import GroupResolver
from src.apps.node_manager.models import Node
from src.apps.permission_manager.models import ResourceGrant, ResourceRoleTemplate
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.user_manager.models import User
from src.plugin_sdk.authz import require_node_permission, require_nodes_permission


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
class ResourceAuthzIntegrationTest(TestCase):
    """资源授权集成用例：GroupResolver、插件 SDK 装饰器、LLM 工具拦截与 API Key 白名单。"""

    def setUp(self):
        """构建归属者与无权用户、生产集群及两台成员节点。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        invalidate_resource_authz_cache(immediate=True)

        self.owner = User.objects.create(userName="owner_int", email="owner@t.local", password="x", passwordSalt=uuid.uuid4().hex)
        self.user = User.objects.create(userName="user_int", email="user@t.local", password="x", passwordSalt=uuid.uuid4().hex)
        seed = PermissionSeedService()
        seed.assign_user_group(self.owner, "user")
        seed.assign_user_group(self.user, "user")

        self.group = Node_Group.objects.create(name="Prod-Cluster", leader=self.owner)
        self.n1 = Node.objects.create(name="prod-1", token_hash=uuid.uuid4().hex, token_salt=uuid.uuid4().hex, creator=self.owner)
        self.n2 = Node.objects.create(name="prod-2", token_hash=uuid.uuid4().hex, token_salt=uuid.uuid4().hex, creator=self.owner)
        NodeGroupMembership.objects.create(node=self.n1, group=self.group, primary=True)
        NodeGroupMembership.objects.create(node=self.n2, group=self.group, primary=True)

        self.tpl_cluster_op = ResourceRoleTemplate.objects.get(key="cluster_operator")

    def test_plan_a_group_resolver_partial_and_strict_modes(self):
        """GroupResolver 部分模式过滤无权节点并计数，严格模式对缺失授权直接拒绝。"""
        # 给 user 授予集群运维权，但对 n2 加单节点显式拒绝
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user.id,
            scope_type="node_group",
            scope_id=str(self.group.id),
            effect="allow",
            role_template=self.tpl_cluster_op,
        )
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user.id,
            scope_type="node",
            scope_id=str(self.n2.uuid),
            effect="deny",
            permission_codes=["node.*"],
        )
        invalidate_resource_authz_cache(immediate=True)

        # 方案 A 普通批量模式：只返回有权的 n1，记录 denied_count=1
        sel = GroupResolver.from_group(
            self.group,
            user=self.user,
            required_cluster_permission="cluster.command.execute",
            required_node_permission="node.edit",
            strict_all_targets=False,
        )
        self.assertEqual([n.uuid for n in sel.nodes], [self.n1.uuid])
        self.assertEqual(sel.denied_count, 1)

        # 方案 A 严格一致性模式（如联邦/维护窗口）：缺一台直接拒绝
        with self.assertRaises(PermissionError):
            GroupResolver.from_group(
                self.group,
                user=self.user,
                required_cluster_permission="cluster.command.execute",
                required_node_permission="node.edit",
                strict_all_targets=True,
            )

        # 全部节点均无权：直接拒绝
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user.id,
            scope_type="node",
            scope_id=str(self.n1.uuid),
            effect="deny",
            permission_codes=["node.*"],
        )
        invalidate_resource_authz_cache(immediate=True)
        with self.assertRaises(PermissionError):
            GroupResolver.from_group(
                self.group,
                user=self.user,
                required_cluster_permission="cluster.command.execute",
                required_node_permission="node.edit",
                strict_all_targets=False,
            )

    def test_llm_tool_resource_permission_and_api_key_scope_restrictions(self):
        """LLM 工具资源拦截：节点授权与 API Key 白名单求交后取交集裁决。"""
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user.id,
            scope_type="node",
            scope_id=str(self.n1.uuid),
            effect="allow",
            permission_codes=["node.power.reboot"],
        )
        invalidate_resource_authz_cache(immediate=True)

        spec = ToolSpec(
            name="reboot_node",
            description="reboot",
            parameters_schema={"type": "object"},
            risk_level=RiskLevel.SYSTEM,
            required_permission="node.power.reboot",
            resource_scope="node",
            resource_param="node_uuid",
        )

        # 有权节点放行
        ok, _ = check_tool_resource_permission(spec, {"node_uuid": str(self.n1.uuid)}, self.user)
        self.assertTrue(ok)
        # 无权节点拦截
        ok2, _ = check_tool_resource_permission(spec, {"node_uuid": str(self.n2.uuid)}, self.user)
        self.assertFalse(ok2)
        # 叠加 API Key 资源白名单（仅允许 n2）：取交集后 n1 也被拦截
        ok3, reason3 = check_tool_resource_permission(
            spec,
            {"node_uuid": str(self.n1.uuid)},
            self.user,
            api_key_scope_restrictions={"node_uuids": [str(self.n2.uuid)]},
        )
        self.assertFalse(ok3)
        self.assertIn("API Key", reason3)

    def test_plugin_sdk_authz_decorators(self):
        """插件 SDK 鉴权装饰器：单节点拒绝越权，批量模式过滤并返回跳过计数。"""

        class _FakeAuthz:
            """把 SDK 调用转发到真实资源授权服务的假授权器。"""

            def require_node(self, node_uuid, perm):
                """对单节点执行真实资源鉴权。"""
                default_resource_authz_service.require_node(outer_user, node_uuid, perm)

            def filter_node_uuids(self, uuids, perm, mode="filter"):
                """按 mode 过滤节点：all 模式遇拒绝抛错，filter 模式返回白名单与跳过数。"""
                allowed = [u for u in uuids if default_resource_authz_service.can_node(outer_user, u, perm)]
                skipped = len(uuids) - len(allowed)
                if mode == "all" and skipped:
                    raise PermissionError("strict_denied")
                if not allowed:
                    raise PermissionError("empty")
                return allowed, skipped

        class _FakeCtx:
            """携带假授权器的最小调用上下文。"""

            nodes = object()
            authz = _FakeAuthz()

        outer_user = self.user
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user.id,
            scope_type="node",
            scope_id=str(self.n1.uuid),
            effect="allow",
            permission_codes=["plugin.demo.run"],
        )
        invalidate_resource_authz_cache(immediate=True)

        @require_node_permission("plugin.demo.run")
        def run_single(ctx, node_uuid):
            """单节点被测函数：有权放行，无权抛 PermissionError。"""
            return node_uuid

        @require_nodes_permission("plugin.demo.run", mode="filter")
        def run_batch(ctx, node_uuids, authorized_node_uuids=None, skipped_unauthorized_count=0):
            """批量被测函数：filter 模式返回白名单与跳过计数。"""
            return authorized_node_uuids, skipped_unauthorized_count

        ctx = _FakeCtx()
        self.assertEqual(run_single(ctx, node_uuid=str(self.n1.uuid)), str(self.n1.uuid))
        with self.assertRaises(PermissionError):
            run_single(ctx, node_uuid=str(self.n2.uuid))

        allowed, skipped = run_batch(ctx, node_uuids=[str(self.n1.uuid), str(self.n2.uuid)])
        self.assertEqual(allowed, [str(self.n1.uuid)])
        self.assertEqual(skipped, 1)
