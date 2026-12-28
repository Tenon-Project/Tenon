"""Phase 1 资源作用域授权引擎、SQL 下推分页与旧策略迁移测试。"""
from __future__ import annotations

from datetime import datetime, time, timedelta
import uuid

from django.core.cache import cache
from django.test import TestCase, override_settings
from django.utils import timezone

from src.apps.core.authz.resource import (
    default_resource_authz_service,
    invalidate_resource_authz_cache,
)
from src.apps.core.authz.resource.migration import migrate_legacy_group_policies_to_resource_grants
from src.apps.group.manager.models import (
    Group_User_Permission,
    GroupAccessPolicy,
    Node_Group,
    NodeGroupMembership,
    NodeGroupResolution,
)
from src.apps.node_manager.models import Node, Node_Tag
from src.apps.permission_manager.models import (
    PermissionCode,
    PermissionGroup,
    ResourceGrant,
    ResourceRoleTemplate,
    UserGroupMembership,
)
from src.apps.permission_manager.services import PermissionSeedService
from src.apps.user_manager.models import User


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
class ResourceAuthzEngineTest(TestCase):
    """资源作用域授权引擎核心用例：可见性隔离、优先级、时间窗与 SQL 下推。"""

    def setUp(self):
        """构建多角色用户、双集群、节点与角色模板基础数据。"""
        cache.clear()
        PermissionSeedService().sync_tables(apply_default_groups=True)
        invalidate_resource_authz_cache()

        self.super_admin = User.objects.create(userName="sa_test", email="sa@test.local", password="x", passwordSalt=uuid.uuid4().hex)
        self.admin = User.objects.create(userName="admin_test", email="admin@test.local", password="x", passwordSalt=uuid.uuid4().hex)
        self.normal_user = User.objects.create(userName="user_test", email="user@test.local", password="x", passwordSalt=uuid.uuid4().hex)
        self.other_user = User.objects.create(userName="other_test", email="other@test.local", password="x", passwordSalt=uuid.uuid4().hex)

        seed = PermissionSeedService()
        seed.assign_user_group(self.super_admin, "super_admin")
        seed.assign_user_group(self.admin, "admin")
        seed.assign_user_group(self.normal_user, "user")
        seed.assign_user_group(self.other_user, "user")

        self.group_a = Node_Group.objects.create(name="Cluster-A", leader=self.other_user)
        self.group_b = Node_Group.objects.create(name="Cluster-B", leader=self.other_user)
        self.tag_gpu = Node_Tag.objects.create(tag_name="gpu-a100")

        self.node_1 = self._make_node("node-1", creator=self.other_user)
        self.node_2 = self._make_node("node-2", creator=self.other_user)
        self.node_3 = self._make_node("node-3", creator=self.other_user)
        self.node_own = self._make_node("node-own", creator=self.normal_user)

        NodeGroupMembership.objects.create(node=self.node_1, group=self.group_a, primary=True)
        NodeGroupMembership.objects.create(node=self.node_2, group=self.group_a, primary=True)
        NodeGroupResolution.objects.create(node=self.node_3, group=self.group_b, source="rule")
        self.node_2.tags.add(self.tag_gpu)

        self.tpl_node_viewer = ResourceRoleTemplate.objects.get(key="node_viewer")
        self.tpl_node_op = ResourceRoleTemplate.objects.get(key="node_operator")
        self.tpl_cluster_op = ResourceRoleTemplate.objects.get(key="cluster_operator")
        self.tpl_cluster_viewer = ResourceRoleTemplate.objects.get(key="cluster_viewer")

    @staticmethod
    def _make_node(name: str, *, creator: User) -> Node:
        """创建一台带随机凭证的节点并归属指定创建者。"""
        return Node.objects.create(
            name=name,
            token_hash=uuid.uuid4().hex,
            token_salt=uuid.uuid4().hex,
            creator=creator,
        )

    def test_node_view_vs_node_view_all_isolation(self):
        """node.view 与 node.view_all 的可见范围隔离：普通用户只见自建节点，admin 见全量。"""
        svc = default_resource_authz_service
        # 普通用户默认仅有 node.view（可见节点管理），不含 node.view_all，只能看到自己创建的节点
        visible_uuids = set(svc.filter_nodes(self.normal_user, "node.view").values_list("uuid", flat=True))
        self.assertEqual(visible_uuids, {self.node_own.uuid})
        self.assertFalse(svc.can_node(self.normal_user, self.node_1.uuid, "node.view"))
        self.assertTrue(svc.can_node(self.normal_user, self.node_own.uuid, "node.view"))

        # admin 默认拥有 node.view_all 与 node.*，可见全量节点
        admin_uuids = set(svc.filter_nodes(self.admin, "node.view").values_list("uuid", flat=True))
        self.assertEqual(admin_uuids, {self.node_1.uuid, self.node_2.uuid, self.node_3.uuid, self.node_own.uuid})

    def test_scope_precedence_and_explicit_deny_override(self):
        """作用域优先级：同节点显式 deny 覆盖集群 allow，且列表 SQL 下推同步排除。"""
        svc = default_resource_authz_service
        # 1. 给 normal_user 授予 Cluster-A 的 cluster_operator（隐含成员节点 node_operator）
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.normal_user.id,
            scope_type="node_group",
            scope_id=str(self.group_a.id),
            effect="allow",
            role_template=self.tpl_cluster_op,
        )
        # 2. 对 node_2 单独添加单节点显式 deny（排除敏感机）
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.normal_user.id,
            scope_type="node",
            scope_id=str(self.node_2.uuid),
            effect="deny",
            permission_codes=["node.*"],
        )
        invalidate_resource_authz_cache()

        # node_1 继承 Cluster-A -> 具备 node.edit，但不具备 node.delete（node_operator 不含 delete）
        self.assertTrue(svc.can_node(self.normal_user, self.node_1.uuid, "node.view"))
        self.assertTrue(svc.can_node(self.normal_user, self.node_1.uuid, "node.edit"))
        self.assertFalse(svc.can_node(self.normal_user, self.node_1.uuid, "node.delete"))

        # node_2 被单节点 deny 覆盖集群 allow
        dec = svc.resolve_node_permission(self.normal_user, self.node_2.uuid, "node.view")
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.reason, "resource_grant")
        self.assertEqual(dec.matched_trace.effect, "deny")

        # 列表 SQL 下推同样排除 node_2
        visible = set(svc.filter_nodes(self.normal_user, "node.view").values_list("uuid", flat=True))
        self.assertEqual(visible, {self.node_own.uuid, self.node_1.uuid})

    def test_tag_grant_and_dynamic_group_resolution(self):
        """标签作用域授权与动态规则组成员解析均可被鉴权引擎正确消费。"""
        svc = default_resource_authz_service
        # 按标签授权给 user 权限组（验证权限组主体 + 标签作用域）
        user_group = PermissionGroup.objects.get(key="user")
        ResourceGrant.objects.create(
            principal_type="permission_group",
            principal_id=user_group.id,
            scope_type="node_tag",
            scope_id=str(self.tag_gpu.id),
            effect="allow",
            role_template=self.tpl_node_viewer,
        )
        # 动态规则组 Cluster-B 授权
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.normal_user.id,
            scope_type="node_group",
            scope_id=str(self.group_b.id),
            effect="allow",
            role_template=self.tpl_cluster_viewer,
        )
        invalidate_resource_authz_cache()

        self.assertTrue(svc.can_node(self.normal_user, self.node_2.uuid, "node.view"))
        self.assertFalse(svc.can_node(self.normal_user, self.node_2.uuid, "node.edit"))
        self.assertTrue(svc.can_node(self.normal_user, self.node_3.uuid, "node.view"))

        visible = set(svc.filter_nodes(self.normal_user, "node.view").values_list("uuid", flat=True))
        self.assertEqual(visible, {self.node_own.uuid, self.node_2.uuid, self.node_3.uuid})

    def test_local_schedule_and_expires_at(self):
        """本地时间窗（含跨午夜）与绝对过期时间参与授权裁决。"""
        svc = default_resource_authz_service
        # 构造一个跨午夜时间窗：22:00 ~ 06:00，仅周一 (bit 0)
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.normal_user.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=self.tpl_node_op,
            schedule_enabled=True,
            weekdays=1 << 0,  # Monday
            start_time=time(22, 0),
            end_time=time(6, 0),
        )
        invalidate_resource_authz_cache()

        tz = timezone.get_current_timezone()
        # 2026-11-30 是周一
        mon_2300 = timezone.make_aware(datetime(2026, 11, 30, 23, 0, 0), tz)
        mon_1200 = timezone.make_aware(datetime(2026, 11, 30, 12, 0, 0), tz)
        tue_2300 = timezone.make_aware(datetime(2026, 12, 1, 23, 0, 0), tz)

        self.assertTrue(svc.resolve_node_permission(self.normal_user, self.node_1.uuid, "node.edit", now=mon_2300).allowed)
        self.assertFalse(svc.resolve_node_permission(self.normal_user, self.node_1.uuid, "node.edit", now=mon_1200).allowed)
        self.assertFalse(svc.resolve_node_permission(self.normal_user, self.node_1.uuid, "node.edit", now=tue_2300).allowed)

        # 绝对过期时间校验
        past = timezone.now() - timedelta(minutes=5)
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.normal_user.id,
            scope_type="node",
            scope_id=str(self.node_3.uuid),
            effect="allow",
            role_template=self.tpl_node_op,
            expires_at=past,
        )
        invalidate_resource_authz_cache()
        self.assertFalse(svc.can_node(self.normal_user, self.node_3.uuid, "node.edit"))

    def test_plugin_scoped_permission_auto_aggregated_into_role_template(self):
        """插件权限码按 default_resource_roles 自动并入角色模板参与裁决。"""
        svc = default_resource_authz_service
        PermissionCode.objects.create(
            code="plugin.device_patrol.run",
            module_id="plugin.device_patrol",
            risk_level="write",
            scopes=["global", "node_group", "node"],
            default_resource_roles=["node_operator"],
            active=True,
        )
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.normal_user.id,
            scope_type="node",
            scope_id=str(self.node_1.uuid),
            effect="allow",
            role_template=self.tpl_node_op,
        )
        invalidate_resource_authz_cache()

        self.assertTrue(svc.can_node(self.normal_user, self.node_1.uuid, "plugin.device_patrol.run"))
        self.assertFalse(svc.can_node(self.normal_user, self.node_2.uuid, "plugin.device_patrol.run"))

    def test_legacy_group_policy_migration_idempotent(self):
        """旧版组策略迁移幂等：重复执行不产生重复授权行。"""
        # 同时造一条 v1 GroupAccessPolicy 和一条历史 Group_User_Permission
        GroupAccessPolicy.objects.create(
            group=self.group_a,
            user=self.normal_user,
            monday=True,
            tuesday=False,
            wednesday=True,
            thursday=False,
            friday=True,
            saturday=False,
            sunday=False,
            start_time=time(9, 0),
            end_time=time(18, 0),
        )
        legacy_perm = Group_User_Permission.objects.create(
            monday=True,
            tuesday=True,
            wednesday=True,
            thursday=True,
            friday=True,
            saturday=True,
            sunday=True,
            start_time=time(0, 0),
            end_time=time(23, 59),
        )
        legacy_perm.user_list.add(self.normal_user)
        self.group_b.user_permission.add(legacy_perm)

        res1 = migrate_legacy_group_policies_to_resource_grants()
        self.assertEqual(res1["migrated_v1"], 1)
        self.assertEqual(res1["migrated_legacy"], 1)

        # 再次执行必须完全幂等
        res2 = migrate_legacy_group_policies_to_resource_grants()
        self.assertEqual(res2["migrated_v1"], 0)
        self.assertEqual(res2["migrated_legacy"], 0)

        self.assertEqual(
            ResourceGrant.objects.filter(
                principal_type="user",
                principal_id=self.normal_user.id,
                scope_type="node_group",
            ).count(),
            2,
        )

    def test_batch_nodes_sql_pushdown_constant_queries(self):
        """批量节点列表 SQL 下推：查询次数保持常数级、不随节点数量增长。"""
        # 批量造 100 台节点验证 SQL 下推查询次数不随节点数量增长
        bulk_nodes = [
            Node(name=f"bulk-node-{i}", token_hash=uuid.uuid4().hex, token_salt=uuid.uuid4().hex, creator=self.other_user)
            for i in range(100)
        ]
        Node.objects.bulk_create(bulk_nodes)
        NodeGroupMembership.objects.bulk_create([
            NodeGroupMembership(node=n, group=self.group_a, primary=True) for n in bulk_nodes[:50]
        ])
        ResourceGrant.objects.create(
            principal_type="user",
            principal_id=self.normal_user.id,
            scope_type="node_group",
            scope_id=str(self.group_a.id),
            effect="allow",
            role_template=self.tpl_cluster_viewer,
        )
        invalidate_resource_authz_cache()

        svc = default_resource_authz_service
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        with CaptureQueriesContext(connection) as ctx:
            page = list(svc.filter_nodes(self.normal_user, "node.view").order_by("name")[:20])
        self.assertEqual(len(page), 20)
        self.assertLessEqual(len(ctx), 15)
