"""资源作用域授权 R2 复查（F10/F12/F14/F17）回归测试。

覆盖：
- F10：上下文成员关系与继承边的上下文传播在列表过滤、批量摘要、单点裁决间一致；
- F12：多作用域叠加（节点/集群/标签、不同主体与权重）时列表过滤与单点裁决排序一致；
- F14：query/simulate 的 scopeId 严格类型校验、模板 PATCH 跨字段校验；
- F17：授权 POST 数据库级幂等去重（含 permission_codes 差异）、模板 PATCH/DELETE 事务与审计、
  授权 PATCH 不在可空外键连接上加锁。
"""
from __future__ import annotations

import json
import threading
import unittest
import uuid

import pytest
from datetime import time, timedelta

from django.core.cache import cache
from django.db import IntegrityError, close_old_connections, connection, transaction
from django.test import Client, TestCase, TransactionTestCase, override_settings
from django.utils import timezone

from src.apps.audit.models import Audit
from src.apps.core.authz.resource import (
    default_resource_authz_service,
    invalidate_resource_authz_cache,
)
from src.apps.group.manager.models import NodeGroupMembership, Node_Group
from src.apps.node_manager.models import Node, Node_Tag
from src.apps.permission_manager.models import (
    GroupInheritance,
    compute_context_hash,
    GroupPermissionNode,
    PermissionGroup,
    ResourceGrant,
    ResourceRoleTemplate,
    UserGroupMembership,
)
from src.apps.user_manager.models import User
from src.util.jwtUtils import generate_access_token

GRANT_CREATE_URL = "/api/permissions/resource-grants"
GRANT_DETAIL_URL = "/api/permissions/resource-grants/{grant_id}"
GRANT_SIMULATE_URL = "/api/permissions/resource-grants/simulate"
TEMPLATE_DETAIL_URL = "/api/permissions/resource-role-templates/{key}"


@override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}})
class ResourceAuthzR2Base(TestCase):
    """构建真实身份链（用户 → 权限组 → 上下文成员关系 → 继承边）与节点拓扑。"""

    def setUp(self) -> None:
        """建立管理员、普通用户、权限组、节点、标签与资源角色模板。"""
        cache.clear()
        self.admin = User.objects.create(
            userName="r2_admin",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="r2_admin@example.com",
        )
        super_group, _ = PermissionGroup.objects.get_or_create(
            key="super_admin",
            defaults={"name": "super_admin", "weight": 1000},
        )
        GroupPermissionNode.objects.get_or_create(group=super_group, node="*", defaults={"value": True})
        UserGroupMembership.objects.get_or_create(user=self.admin, group=super_group)

        self.user_a = User.objects.create(
            userName="r2_user_a",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="r2_user_a@example.com",
        )
        self.user_b = User.objects.create(
            userName="r2_user_b",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="r2_user_b@example.com",
        )

        self.node_1 = Node.objects.create(
            name="r2-node-1", description="", token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex, creator=self.admin,
        )
        self.node_2 = Node.objects.create(
            name="r2-node-2", description="", token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex, creator=self.admin,
        )
        self.node_3 = Node.objects.create(
            name="r2-node-3", description="", token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex, creator=self.admin,
        )
        self.node_4 = Node.objects.create(
            name="r2-node-4", description="", token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex, creator=self.admin,
        )
        self.group_alpha = Node_Group.objects.create(name="r2-alpha", description="", leader=self.admin)
        self.group_beta = Node_Group.objects.create(name="r2-beta", description="", leader=self.admin)
        NodeGroupMembership.objects.create(node=self.node_1, group=self.group_alpha, primary=True)
        NodeGroupMembership.objects.create(node=self.node_2, group=self.group_beta, primary=True)
        NodeGroupMembership.objects.create(node=self.node_3, group=self.group_alpha, primary=True)
        NodeGroupMembership.objects.create(node=self.node_3, group=self.group_beta, primary=False)
        NodeGroupMembership.objects.create(node=self.node_4, group=self.group_beta, primary=True)

        self.tag_alpha = Node_Tag.objects.create(tag_name="r2-tag-alpha")
        self.tag_beta = Node_Tag.objects.create(tag_name="r2-tag-beta")
        self.tag_shared = Node_Tag.objects.create(tag_name="r2-tag-shared")
        self.node_1.tags.add(self.tag_alpha, self.tag_shared)
        self.node_2.tags.add(self.tag_beta)
        self.node_4.tags.add(self.tag_shared)

        self.tpl_viewer, _ = ResourceRoleTemplate.objects.update_or_create(
            key="node_viewer",
            defaults={
                "name": "节点只读",
                "scope_kind": "node",
                "permission_codes": ["node.view", "node.telemetry.read"],
            },
        )
        self.tpl_node_admin, _ = ResourceRoleTemplate.objects.update_or_create(
            key="node_admin",
            defaults={
                "name": "节点管理员",
                "scope_kind": "node",
                "permission_codes": ["node.view", "node.terminal.connect", "node.access.manage"],
            },
        )
        self.tpl_cluster_reader, _ = ResourceRoleTemplate.objects.update_or_create(
            key="cluster_reader",
            defaults={
                "name": "集群只读",
                "scope_kind": "node_group",
                "permission_codes": ["cluster.group.read", "node.view"],
            },
        )
        self.tpl_cluster_admin, _ = ResourceRoleTemplate.objects.update_or_create(
            key="cluster_admin",
            defaults={
                "name": "集群管理员",
                "scope_kind": "node_group",
                "permission_codes": ["cluster.group.read", "cluster.group.write", "node.view"],
            },
        )
        invalidate_resource_authz_cache(immediate=True)

    # ── 辅助方法 ────────────────────────────────────────────────────────

    def _perm_group(self, key: str, weight: int) -> PermissionGroup:
        """创建权限组并返回实例。"""
        return PermissionGroup.objects.create(key=key, name=key, weight=weight)

    def _member(self, user: User, group: PermissionGroup, contexts: dict | None = None) -> UserGroupMembership:
        """创建用户组成员关系并失效授权缓存。"""
        membership = UserGroupMembership.objects.create(user=user, group=group, contexts=contexts or {})
        invalidate_resource_authz_cache(immediate=True)
        return membership

    def _grant(
        self,
        *,
        principal_type: str,
        principal_id: int,
        scope_type: str,
        scope_id: str,
        effect: str = "allow",
        template: ResourceRoleTemplate | None = None,
        permission_codes: list[str] | None = None,
    ) -> ResourceGrant:
        """创建资源授权记录并失效授权缓存。"""
        grant = ResourceGrant.objects.create(
            principal_type=principal_type,
            principal_id=principal_id,
            scope_type=scope_type,
            scope_id=str(scope_id),
            effect=effect,
            role_template=template,
            permission_codes=permission_codes or [],
        )
        invalidate_resource_authz_cache(immediate=True)
        return grant

    def _visible_node_uuids(self, user: User, code: str = "node.view") -> set[str]:
        """返回授权服务列表过滤后可见节点的 UUID 集合。"""
        return {
            str(u)
            for u in default_resource_authz_service.filter_nodes(user, code).values_list("uuid", flat=True)
        }

    def _all_node_uuids(self) -> set[str]:
        """返回数据库中全部节点的 UUID 集合。"""
        return {str(u) for u in Node.objects.values_list("uuid", flat=True)}

    def _assert_node_list_single_parity(self, user: User, code: str = "node.view") -> set[str]:
        """断言列表过滤结果与逐节点单点裁决完全一致，并返回可见节点集合。"""
        visible = self._visible_node_uuids(user, code)
        decided = {
            u
            for u in self._all_node_uuids()
            if default_resource_authz_service.can_node(user, u, code)
        }
        self.assertEqual(visible, decided, "列表过滤与单点裁决不一致")
        return visible

    def _assert_group_list_single_parity(self, user: User, code: str = "cluster.group.read") -> set[str]:
        """断言集群列表过滤与集群单点裁决完全一致，并返回可见集群 ID 集合。"""
        visible = {
            str(g)
            for g in default_resource_authz_service.filter_groups(user, code).values_list("id", flat=True)
        }
        decided = {
            str(g)
            for g in Node_Group.objects.values_list("id", flat=True)
            if default_resource_authz_service.can_group(user, g, code)
        }
        self.assertEqual(visible, decided, "集群列表过滤与单点裁决不一致")
        return visible

    def _auth_headers(self, user: User | None = None) -> dict:
        """生成指定用户（默认管理员）的 Bearer 认证头。"""
        actor = user or self.admin
        token = generate_access_token(actor.id, actor.userName)
        return {"HTTP_AUTHORIZATION": f"Bearer {token}"}


class ContextualMembershipParityTest(ResourceAuthzR2Base):
    """F10：上下文成员关系与继承边上下文必须在所有读取路径上一致生效。"""

    def test_contextual_membership_limits_grant_in_all_read_paths(self) -> None:
        """仅在集群 alpha 上下文生效的组授权，列表/批量/单点三条路径均只覆盖 alpha 内节点。"""
        ctx_group = self._perm_group("r2_ctx_reader", 10)
        self._member(self.user_a, ctx_group, {"node_group": str(self.group_alpha.id)})
        self._grant(
            principal_type="permission_group",
            principal_id=ctx_group.id,
            scope_type="node_tag",
            scope_id=str(self.tag_shared.id),
            template=self.tpl_viewer,
        )

        visible = self._assert_node_list_single_parity(self.user_a)
        self.assertEqual(visible, {str(self.node_1.uuid)})

        batch = default_resource_authz_service.batch_effective_node_permissions(
            self.user_a,
            [self.node_1.uuid, self.node_2.uuid, self.node_3.uuid, self.node_4.uuid],
            ["node.view"],
        )
        self.assertEqual(batch[str(self.node_1.uuid)], ["node.view"])
        self.assertEqual(batch[str(self.node_2.uuid)], [])
        self.assertEqual(batch[str(self.node_3.uuid)], [])
        self.assertEqual(batch[str(self.node_4.uuid)], [], "同一标签但不在上下文集群内的节点不得放行")

        self.assertIn("node.view", default_resource_authz_service.effective_node_permissions(
            self.user_a, self.node_1.uuid, codes=["node.view"]
        ).allowed_codes)
        self.assertEqual(
            default_resource_authz_service.effective_node_permissions(
                self.user_a, self.node_2.uuid, codes=["node.view"]
            ).allowed_codes,
            (),
        )
        self.assertFalse(default_resource_authz_service.can_node(self.user_a, self.node_2.uuid, "node.view"))
        self.assertFalse(default_resource_authz_service.can_node(self.user_a, self.node_3.uuid, "node.view"))
        self.assertFalse(default_resource_authz_service.can_node(self.user_a, self.node_4.uuid, "node.view"))

    def test_inheritance_edge_context_limits_parent_grant_everywhere(self) -> None:
        """继承边携带的集群上下文必须同时约束父组授权在列表与单点裁决中的生效范围。"""
        child = self._perm_group("r2_child", 10)
        parent = self._perm_group("r2_parent", 50)
        GroupInheritance.objects.create(
            child=child,
            parent=parent,
            contexts={"node_group": str(self.group_beta.id)},
        )
        self._member(self.user_a, child)
        self._grant(
            principal_type="permission_group",
            principal_id=parent.id,
            scope_type="node_tag",
            scope_id=str(self.tag_shared.id),
            template=self.tpl_viewer,
        )

        visible = self._assert_node_list_single_parity(self.user_a)
        self.assertEqual(visible, {str(self.node_4.uuid)})
        self.assertEqual(
            default_resource_authz_service.effective_node_permissions(
                self.user_a, self.node_1.uuid, codes=["node.view"]
            ).allowed_codes,
            (),
        )
        self.assertIn(
            "node.view",
            default_resource_authz_service.effective_node_permissions(
                self.user_a, self.node_4.uuid, codes=["node.view"]
            ).allowed_codes,
        )
        self.assertFalse(
            default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"),
            "继承边上下文外的同标签节点不得继承父组权限",
        )

    def test_incompatible_context_chain_yields_no_grant(self) -> None:
        """成员关系与继承边上下文同键不同值时路径不可满足，任何读取路径都不得授予权限。"""
        child = self._perm_group("r2_conflict_child", 10)
        parent = self._perm_group("r2_conflict_parent", 50)
        GroupInheritance.objects.create(
            child=child,
            parent=parent,
            contexts={"node_group": str(self.group_beta.id)},
        )
        self._member(self.user_a, child, {"node_group": str(self.group_alpha.id)})
        self._grant(
            principal_type="permission_group",
            principal_id=parent.id,
            scope_type="node_tag",
            scope_id=str(self.tag_shared.id),
            template=self.tpl_viewer,
        )

        self.assertEqual(self._assert_node_list_single_parity(self.user_a), set())

    def test_contextual_membership_covers_group_target_lists(self) -> None:
        """集群作用域授权的上下文过滤在 filter_groups / can_group / effective_group_permissions 上一致。"""
        ctx_group = self._perm_group("r2_ctx_cluster_reader", 10)
        self._member(self.user_a, ctx_group, {"node_group": str(self.group_alpha.id)})
        grant = self._grant(
            principal_type="permission_group",
            principal_id=ctx_group.id,
            scope_type="node_group",
            scope_id=str(self.group_beta.id),
            template=self.tpl_cluster_reader,
        )
        self.assertEqual(
            self._assert_group_list_single_parity(self.user_a),
            set(),
            "集群授权落在上下文之外的集群时不得生效",
        )

        moved = {"node_group": str(self.group_beta.id)}
        UserGroupMembership.objects.filter(user=self.user_a, group=ctx_group).update(
            contexts=moved,
            context_hash=compute_context_hash(moved),
        )
        invalidate_resource_authz_cache(immediate=True)
        self.assertEqual(self._assert_group_list_single_parity(self.user_a), {str(self.group_beta.id)})
        self.assertIn(
            "cluster.group.read",
            default_resource_authz_service.effective_group_permissions(
                self.user_a, self.group_beta.id, codes=["cluster.group.read"]
            ).allowed_codes,
        )
        self.assertEqual(
            default_resource_authz_service.effective_group_permissions(
                self.user_a, self.group_alpha.id, codes=["cluster.group.read"]
            ).allowed_codes,
            (),
        )
        self.assertEqual(ResourceGrant.objects.filter(id=grant.id).count(), 1)


class MultiScopeRankingParityTest(ResourceAuthzR2Base):
    """F12：多作用域叠加时列表过滤必须复现单点裁决的完整排序。"""

    def test_group_weight_decides_between_two_cluster_scopes(self) -> None:
        """同一节点归属两个集群：高权重集群 allow 必须压过低权重集群 deny。"""
        heavy = self._perm_group("r2_heavy_cluster", 80)
        light = self._perm_group("r2_light_cluster", 10)
        self._member(self.user_a, heavy)
        self._member(self.user_a, light)
        self._grant(
            principal_type="permission_group",
            principal_id=heavy.id,
            scope_type="node_group",
            scope_id=str(self.group_alpha.id),
            effect="allow",
            template=self.tpl_viewer,
        )
        self._grant(
            principal_type="permission_group",
            principal_id=light.id,
            scope_type="node_group",
            scope_id=str(self.group_beta.id),
            effect="deny",
            template=self.tpl_viewer,
        )

        self.assertTrue(default_resource_authz_service.can_node(self.user_a, self.node_3.uuid, "node.view"))
        self.assertTrue(default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"))
        self.assertFalse(default_resource_authz_service.can_node(self.user_a, self.node_2.uuid, "node.view"))
        self.assertEqual(
            self._assert_node_list_single_parity(self.user_a),
            {str(self.node_1.uuid), str(self.node_3.uuid)},
        )

    def test_tag_weight_decides_between_two_tag_scopes(self) -> None:
        """同一标签上高权重组 allow 必须压过低权重组 deny，列表过滤不得一律拒绝。"""
        heavy = self._perm_group("r2_heavy_tag", 60)
        light = self._perm_group("r2_light_tag", 5)
        self._member(self.user_a, heavy)
        self._member(self.user_a, light)
        self._grant(
            principal_type="permission_group",
            principal_id=heavy.id,
            scope_type="node_tag",
            scope_id=str(self.tag_alpha.id),
            effect="allow",
            template=self.tpl_viewer,
        )
        self._grant(
            principal_type="permission_group",
            principal_id=light.id,
            scope_type="node_tag",
            scope_id=str(self.tag_alpha.id),
            effect="deny",
            template=self.tpl_viewer,
        )

        self.assertTrue(default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"))
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), {str(self.node_1.uuid)})

    def test_node_scope_beats_cluster_scope_in_both_paths(self) -> None:
        """节点作用域优先级高于集群作用域：节点级 deny 必须压过集群级高权重 allow。"""
        heavy = self._perm_group("r2_node_vs_cluster", 90)
        light = self._perm_group("r2_node_deny", 5)
        self._member(self.user_a, heavy)
        self._member(self.user_a, light)
        self._grant(
            principal_type="permission_group",
            principal_id=heavy.id,
            scope_type="node_group",
            scope_id=str(self.group_beta.id),
            effect="allow",
            template=self.tpl_viewer,
        )
        self._grant(
            principal_type="permission_group",
            principal_id=light.id,
            scope_type="node",
            scope_id=str(self.node_2.uuid),
            effect="deny",
            template=self.tpl_viewer,
        )

        self.assertFalse(default_resource_authz_service.can_node(self.user_a, self.node_2.uuid, "node.view"))
        self.assertTrue(default_resource_authz_service.can_node(self.user_a, self.node_3.uuid, "node.view"))
        self.assertTrue(default_resource_authz_service.can_node(self.user_a, self.node_4.uuid, "node.view"))
        self.assertEqual(
            self._assert_node_list_single_parity(self.user_a),
            {str(self.node_3.uuid), str(self.node_4.uuid)},
        )

    def test_user_principal_beats_group_principal_within_same_scope(self) -> None:
        """同作用域下用户级 allow 必须压过权限组 deny（principal 优先级）。"""
        group = self._perm_group("r2_principal_group", 70)
        self._member(self.user_a, group)
        self._grant(
            principal_type="permission_group",
            principal_id=group.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="deny",
            template=self.tpl_viewer,
        )
        self._grant(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            template=self.tpl_viewer,
        )

        self.assertTrue(default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"))
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), {str(self.node_1.uuid)})

    def test_exact_pattern_beats_wildcard_deny_in_both_paths(self) -> None:
        """同层同权重下精确权限码必须压过通配符授权（匹配特异度）。"""
        self._grant(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="deny",
            permission_codes=["node.*"],
        )
        self._grant(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            permission_codes=["node.view"],
        )

        self.assertTrue(
            default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"),
            "精确码允许必须优先于同层通配符拒绝",
        )
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), {str(self.node_1.uuid)})

    def test_same_rank_conflict_prefers_deny_in_both_paths(self) -> None:
        """作用域、主体、权重与匹配特异度完全相同时拒绝优先。"""
        self._grant(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            permission_codes=["node.view"],
        )
        self._grant(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="deny",
            permission_codes=["node.view"],
        )

        self.assertFalse(
            default_resource_authz_service.can_node(self.user_a, self.node_1.uuid, "node.view"),
            "同层冲突必须拒绝优先",
        )
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), set())

    def test_cluster_list_follows_cluster_scope_ranking(self) -> None:
        """集群列表：高权重组 allow 与低权重组 deny 并存时仍按完整排序放行。"""
        heavy = self._perm_group("r2_cluster_rank_heavy", 70)
        light = self._perm_group("r2_cluster_rank_light", 10)
        self._member(self.user_a, heavy)
        self._member(self.user_a, light)
        self._grant(
            principal_type="permission_group",
            principal_id=heavy.id,
            scope_type="node_group",
            scope_id=str(self.group_alpha.id),
            effect="allow",
            template=self.tpl_cluster_reader,
        )
        self._grant(
            principal_type="permission_group",
            principal_id=light.id,
            scope_type="node_group",
            scope_id=str(self.group_alpha.id),
            effect="deny",
            template=self.tpl_cluster_reader,
        )

        self.assertTrue(default_resource_authz_service.can_group(self.user_a, self.group_alpha.id, "cluster.group.read"))
        self.assertEqual(self._assert_group_list_single_parity(self.user_a), {str(self.group_alpha.id)})


class ScopeIdAndTemplateValidationTest(ResourceAuthzR2Base):
    """F14：作用域 ID 严格类型校验与模板 PATCH 跨字段校验。"""

    def _post(self, url: str, payload: dict, user: User | None = None) -> int:
        """以 JSON 请求体 POST 到指定 URL 并返回状态码。"""
        response = Client().post(
            url,
            data=json.dumps(payload),
            content_type="application/json",
            **self._auth_headers(user),
        )
        return response.status_code

    def test_simulate_rejects_invalid_scope_id(self) -> None:
        """simulate 的 scopeId 类型非法时必须 400，不得因字符串比较静默返回空结论或 500。"""
        base = {"userId": self.user_a.id, "permissionCode": "node.view"}
        for scope_type, scope_id in (
            ("node", "not-a-uuid"),
            ("node", f"{self.node_1.uuid}0"),
            ("node_group", "abc"),
            ("node_group", "0"),
            ("node_group", "1.5"),
            ("node_group", "-3"),
        ):
            status_code = self._post(GRANT_SIMULATE_URL, {**base, "scopeType": scope_type, "scopeId": scope_id})
            self.assertEqual(status_code, 400, f"{scope_type}:{scope_id} 未按类型拒绝")

    def test_query_rejects_invalid_scope_id(self) -> None:
        """列表查询 scopeId 类型非法或与 scopeType 不成对时必须 400。"""
        client = Client()
        headers = self._auth_headers()
        bad_uuid = client.get(
            f"{GRANT_CREATE_URL}?scopeType=node&scopeId=not-a-uuid", **headers
        )
        self.assertEqual(bad_uuid.status_code, 400)
        bad_int = client.get(
            f"{GRANT_CREATE_URL}?scopeType=node_group&scopeId=abc", **headers
        )
        self.assertEqual(bad_int.status_code, 400)
        missing_pair = client.get(f"{GRANT_CREATE_URL}?scopeType=node", **headers)
        self.assertEqual(missing_pair.status_code, 400)

    def test_create_grant_rejects_invalid_scope_id(self) -> None:
        """创建授权时 scopeId 类型必须与 scopeType 匹配，否则 400。"""
        payload = {
            "principalType": "user",
            "principalId": self.user_a.id,
            "scopeType": "node",
            "scopeId": "not-a-uuid",
            "roleTemplateKey": "node_viewer",
        }
        self.assertEqual(self._post(GRANT_CREATE_URL, payload), 400)

    def test_template_patch_rejects_implied_node_role_on_node_scope(self) -> None:
        """节点角色模板 PATCH 传入 impliedNodeRoleKey 必须 400（此前被静默忽略）。"""
        response = Client().patch(
            TEMPLATE_DETAIL_URL.format(key=self.tpl_viewer.key),
            data=json.dumps({"impliedNodeRoleKey": "node_admin"}),
            content_type="application/json",
            **self._auth_headers(),
        )
        self.assertEqual(response.status_code, 400)
        self.tpl_viewer.refresh_from_db()
        self.assertEqual(self.tpl_viewer.implied_node_role_key or "", "")

    def test_template_patch_rejects_unknown_implied_role_and_empty_merge(self) -> None:
        """集群模板 PATCH 的隐含角色必须存在，且不可同时清空权限码与隐含角色。"""
        client = Client()
        headers = self._auth_headers()
        unknown = client.patch(
            TEMPLATE_DETAIL_URL.format(key=self.tpl_cluster_reader.key),
            data=json.dumps({"impliedNodeRoleKey": "not_exists_role"}),
            content_type="application/json",
            **headers,
        )
        self.assertEqual(unknown.status_code, 400)

        empty = client.patch(
            TEMPLATE_DETAIL_URL.format(key=self.tpl_cluster_reader.key),
            data=json.dumps({"permissionCodes": [], "impliedNodeRoleKey": ""}),
            content_type="application/json",
            **headers,
        )
        self.assertEqual(empty.status_code, 400)
        self.tpl_cluster_reader.refresh_from_db()
        self.assertEqual(list(self.tpl_cluster_reader.permission_codes), ["cluster.group.read", "node.view"])


class GrantIdempotencyAndTemplateTransactionTest(ResourceAuthzR2Base):
    """F17：授权 POST 幂等去重、模板写路径事务与审计、授权 PATCH 加锁范围。"""

    def _create_payload(self, **overrides) -> dict:
        """构造节点授权创建请求体，可按关键字覆盖字段。"""
        payload = {
            "principalType": "user",
            "principalId": self.user_a.id,
            "scopeType": "node",
            "scopeId": str(self.node_1.uuid),
            "effect": "allow",
            "roleTemplateKey": "node_viewer",
        }
        payload.update(overrides)
        return payload

    def _post_grant(self, payload: dict) -> tuple[int, dict]:
        """POST 授权创建接口并返回状态码与响应体。"""
        response = Client().post(
            GRANT_CREATE_URL,
            data=json.dumps(payload),
            content_type="application/json",
            **self._auth_headers(),
        )
        return response.status_code, response.json()

    def test_duplicate_post_returns_existing_grant_and_updates_note(self) -> None:
        """重复 POST 返回同一条记录（200），仅补写备注而不产生新行。"""
        payload = self._create_payload(note="首次创建")
        first_status, first_body = self._post_grant(payload)
        self.assertEqual(first_status, 201)
        grant_id = first_body["data"]["grant"]["id"]
        self.assertEqual(first_body["data"]["grant"]["note"], "首次创建")

        second_status, second_body = self._post_grant({**payload, "note": "重复提交"})
        self.assertEqual(second_status, 200)
        self.assertEqual(second_body["data"]["grant"]["id"], grant_id)
        self.assertEqual(second_body["data"]["grant"]["note"], "重复提交")
        self.assertEqual(ResourceGrant.objects.count(), 1)

    def test_post_with_different_permission_codes_creates_new_grant(self) -> None:
        """身份字段相同但 permissionCodes 不同时必须各建一条，不得错误复用已有记录。"""
        payload = self._create_payload(roleTemplateKey="", permissionCodes=["node.view"])
        first_status, first_body = self._post_grant(payload)
        self.assertEqual(first_status, 201)

        second_status, second_body = self._post_grant(
            {**payload, "permissionCodes": ["node.view", "node.telemetry.read"]}
        )
        self.assertEqual(second_status, 201)
        self.assertNotEqual(second_body["data"]["grant"]["id"], first_body["data"]["grant"]["id"])
        self.assertEqual(ResourceGrant.objects.count(), 2)

        third_status, third_body = self._post_grant({**payload, "permissionCodes": ["node.view"]})
        self.assertEqual(third_status, 200)
        self.assertEqual(third_body["data"]["grant"]["id"], first_body["data"]["grant"]["id"])

    def test_dedupe_key_is_unique_at_database_level(self) -> None:
        """dedupe_key 在数据库层唯一，保证并发插入只能成功一次。"""
        payload = self._create_payload()
        status_code, body = self._post_grant(payload)
        self.assertEqual(status_code, 201)
        key = ResourceGrant.objects.get(id=body["data"]["grant"]["id"]).dedupe_key
        self.assertIsNotNone(key)

        with self.assertRaises(IntegrityError):
            with transaction.atomic():
                ResourceGrant.objects.create(
                    principal_type="user",
                    principal_id=self.user_b.id,
                    scope_type="node",
                    scope_id=str(self.node_2.uuid),
                    effect="allow",
                    role_template=self.tpl_viewer,
                    permission_codes=[],
                    dedupe_key=key,
                )

    def test_grant_patch_without_role_template_succeeds(self) -> None:
        """无角色模板（可空外键为空）的授权记录 PATCH 必须成功，不得因连接加锁失败。"""
        grant = self._grant(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            permission_codes=["node.view"],
        )
        response = Client().patch(
            GRANT_DETAIL_URL.format(grant_id=grant.id),
            data=json.dumps({"note": "无模板授权"}),
            content_type="application/json",
            **self._auth_headers(),
        )
        self.assertEqual(response.status_code, 200, response.content.decode("utf-8", errors="ignore"))
        grant.refresh_from_db()
        self.assertEqual(grant.note, "无模板授权")

    def test_template_patch_writes_audit_and_updates_row(self) -> None:
        """模板 PATCH 在事务内更新并提交审计。"""
        client = Client()
        with self.captureOnCommitCallbacks(execute=True):
            response = client.patch(
                TEMPLATE_DETAIL_URL.format(key=self.tpl_cluster_reader.key),
                data=json.dumps({"name": "集群只读-改"}),
                content_type="application/json",
                **self._auth_headers(),
            )
        self.assertEqual(response.status_code, 200)
        self.tpl_cluster_reader.refresh_from_db()
        self.assertEqual(self.tpl_cluster_reader.name, "集群只读-改")
        self.assertTrue(
            Audit.objects.filter(
                action="更新资源角色模板", content__contains=self.tpl_cluster_reader.key
            ).exists()
        )

    def test_template_delete_requires_no_grants_and_writes_audit(self) -> None:
        """模板被授权引用时 DELETE 返回 409；解除引用后删除成功并写审计。"""
        client = Client()
        headers = self._auth_headers()
        self._grant(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node_group",
            scope_id=str(self.group_alpha.id),
            template=self.tpl_cluster_reader,
        )
        conflict = client.delete(TEMPLATE_DETAIL_URL.format(key=self.tpl_cluster_reader.key), **headers)
        self.assertEqual(conflict.status_code, 409)
        self.assertTrue(ResourceRoleTemplate.objects.filter(key=self.tpl_cluster_reader.key).exists())

        ResourceGrant.objects.filter(role_template=self.tpl_cluster_reader).delete()
        invalidate_resource_authz_cache(immediate=True)
        with self.captureOnCommitCallbacks(execute=True):
            deleted = client.delete(TEMPLATE_DETAIL_URL.format(key=self.tpl_cluster_reader.key), **headers)
        self.assertEqual(deleted.status_code, 200)
        self.assertFalse(ResourceRoleTemplate.objects.filter(key=self.tpl_cluster_reader.key).exists())
        self.assertTrue(Audit.objects.filter(action="删除资源角色模板", content__contains="cluster_reader").exists())

    def test_builtin_template_cannot_be_deleted(self) -> None:
        """内置模板 DELETE 必须 400 且记录保留。"""
        ResourceRoleTemplate.objects.filter(key=self.tpl_cluster_reader.key).update(builtin=True)
        response = Client().delete(
            TEMPLATE_DETAIL_URL.format(key=self.tpl_cluster_reader.key), **self._auth_headers()
        )
        self.assertEqual(response.status_code, 400)
        self.assertTrue(ResourceRoleTemplate.objects.filter(key=self.tpl_cluster_reader.key).exists())


@pytest.mark.postgresql
@unittest.skipUnless(connection.vendor == "postgresql", "并发幂等与行锁需在 PostgreSQL 上验证")
class GrantConcurrentIdempotencyPostgresTest(TransactionTestCase):
    """F17：PostgreSQL 上并发重复 POST 必须只落一条记录，且可空外键连接不得阻塞加锁。"""

    def setUp(self) -> None:
        """准备管理员、普通用户与角色模板。"""
        self.admin = User.objects.create(
            userName="r2_pg_admin",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="r2_pg_admin@example.com",
        )
        super_group, _ = PermissionGroup.objects.get_or_create(
            key="super_admin",
            defaults={"name": "super_admin", "weight": 1000},
        )
        GroupPermissionNode.objects.get_or_create(group=super_group, node="*", defaults={"value": True})
        UserGroupMembership.objects.get_or_create(user=self.admin, group=super_group)
        self.user_a = User.objects.create(
            userName="r2_pg_user",
            password="x",
            passwordSalt=uuid.uuid4().hex,
            email="r2_pg_user@example.com",
        )
        self.node_1 = Node.objects.create(
            name="r2-pg-node-1", description="", token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex, creator=self.admin,
        )
        self.tpl_viewer, _ = ResourceRoleTemplate.objects.update_or_create(
            key="node_viewer",
            defaults={"name": "节点只读", "scope_kind": "node", "permission_codes": ["node.view"]},
        )
        invalidate_resource_authz_cache(immediate=True)

    def test_concurrent_identical_post_creates_single_grant(self) -> None:
        """三个并发相同 POST 只落一条授权记录，其余返回已有记录（200）。"""
        payload = {
            "principalType": "user",
            "principalId": self.user_a.id,
            "scopeType": "node",
            "scopeId": str(self.node_1.uuid),
            "effect": "allow",
            "roleTemplateKey": "node_viewer",
        }
        headers = {"HTTP_AUTHORIZATION": f"Bearer {generate_access_token(self.admin.id, self.admin.userName)}"}
        statuses: list[int] = []
        errors: list[str] = []
        barrier = threading.Barrier(3)
        lock = threading.Lock()

        def _worker() -> None:
            """栅栏对齐后并发提交同一授权 POST 并收集状态与错误。"""
            close_old_connections()
            try:
                barrier.wait(timeout=10)
                response = Client().post(
                    GRANT_CREATE_URL,
                    data=json.dumps(payload),
                    content_type="application/json",
                    **headers,
                )
                with lock:
                    statuses.append(response.status_code)
                    if response.status_code >= 400:
                        errors.append(response.content.decode("utf-8", errors="ignore")[:400])
            except Exception as exc:  # noqa: BLE001 - 线程内异常需回传主线程断言
                with lock:
                    errors.append(repr(exc))
            finally:
                close_old_connections()

        threads = [threading.Thread(target=_worker) for _ in range(3)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=30)

        self.assertEqual(errors, [], f"并发请求失败: {errors}")
        self.assertEqual(sorted(statuses), [200, 200, 201])
        self.assertEqual(ResourceGrant.objects.count(), 1)
        self.assertEqual(
            ResourceGrant.objects.filter(principal_type="user", principal_id=self.user_a.id).count(), 1
        )

    def test_grant_lock_without_outer_join_on_postgres(self) -> None:
        """可空外键不参与 FOR UPDATE：无模板授权行可加锁，连接加锁会抛 NotSupportedError。"""
        grant = ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=None,
            permission_codes=["node.view"],
        )
        with transaction.atomic():
            locked = ResourceGrant.objects.select_for_update().filter(id=grant.id).first()
            self.assertIsNotNone(locked)

        with self.assertRaises(Exception):
            with transaction.atomic():
                list(
                    ResourceGrant.objects.select_for_update()
                    .select_related("role_template")
                    .filter(id=grant.id)
                )

    def test_patch_grant_without_template_http_ok_on_postgres(self) -> None:
        """PostgreSQL 上 PATCH 无模板授权必须 200（修复外连接加锁异常）。"""
        grant = ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.user_a.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=None,
            permission_codes=["node.view"],
        )
        response = Client().patch(
            GRANT_DETAIL_URL.format(grant_id=grant.id),
            data=json.dumps({"permissionCodes": ["node.view", "node.telemetry.read"]}),
            content_type="application/json",
            **{"HTTP_AUTHORIZATION": f"Bearer {generate_access_token(self.admin.id, self.admin.userName)}"},
        )
        self.assertEqual(response.status_code, 200, response.content.decode("utf-8", errors="ignore"))
        grant.refresh_from_db()
        self.assertEqual(list(grant.permission_codes), ["node.view", "node.telemetry.read"])


class ExpiryAndScheduleRankingTest(ResourceAuthzR2Base):
    """补充：上下文生效的组授权在过期后必须同时从列表与单点裁决中消失。"""

    def test_expired_contextual_membership_removes_grant_everywhere(self) -> None:
        """上下文成员关系过期后，列表过滤与单点裁决一致地不再授予权限。"""
        ctx_group = self._perm_group("r2_expiring_reader", 10)
        membership = self._member(self.user_a, ctx_group, {"node_group": str(self.group_alpha.id)})
        self._grant(
            principal_type="permission_group",
            principal_id=ctx_group.id,
            scope_type="node_tag",
            scope_id=str(self.tag_alpha.id),
            template=self.tpl_viewer,
        )
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), {str(self.node_1.uuid)})

        UserGroupMembership.objects.filter(id=membership.id).update(
            expires_at=timezone.now() - timedelta(minutes=1)
        )
        invalidate_resource_authz_cache(immediate=True)
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), set())
        self.assertEqual(
            default_resource_authz_service.batch_effective_node_permissions(
                self.user_a, [self.node_1.uuid], ["node.view"]
            )[str(self.node_1.uuid)],
            [],
        )

    def test_time_window_grant_consistent_between_list_and_single(self) -> None:
        """带时间窗的组授权在窗口外必须同时被列表与单点裁决拒绝。"""
        group = self._perm_group("r2_window_group", 10)
        self._member(self.user_a, group)
        grant = ResourceGrant.objects.create(
            principal_type="permission_group",
            principal_id=group.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=self.tpl_viewer,
            schedule_enabled=True,
            weekdays=127,
            start_time=time(0, 0),
            end_time=time(23, 59),
        )
        invalidate_resource_authz_cache(immediate=True)
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), {str(self.node_1.uuid)})

        ResourceGrant.objects.filter(id=grant.id).update(weekdays=0)
        invalidate_resource_authz_cache(immediate=True)
        self.assertEqual(self._assert_node_list_single_parity(self.user_a), set())
        self.assertEqual(
            default_resource_authz_service.batch_effective_node_permissions(
                self.user_a, [self.node_1.uuid], ["node.view"]
            )[str(self.node_1.uuid)],
            [],
        )
