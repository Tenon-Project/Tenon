"""LP 权限目录同步与旧表迁移测试。

覆盖两条真实链路：
- ``PermissionSeedService.sync_tables``：manifest 权限码落目录、内置组/节点/``*``
  落库、重复同步幂等、托管模块下已删除权限被清理；
- ``migrate_legacy_permissions_to_lp``：旧扁平角色表（role /
  role_permission_assignment / user_role_assignment）迁到 LP 组、组节点与成员关系，
  重复执行幂等、``dry_run`` 零写入、无旧表时判定未检测到。
"""
from __future__ import annotations

import unittest

import pytest
from django.db import connection
from django.test import TransactionTestCase

from src.apps.core.contracts.modules import ModuleManifest, PermissionSpec
from src.apps.core.modules.registry import ModuleManifestRegistry
from src.apps.permission_manager.default_roles import DEFAULT_GROUPS
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.permission_manager.services.legacy_migration import (
    has_legacy_permission_tables,
    migrate_legacy_permissions_to_lp,
)
from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService
from src.apps.user_manager.models import User

_LEGACY_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS role (
        id integer NOT NULL PRIMARY KEY AUTOINCREMENT,
        key varchar(64) NOT NULL,
        name varchar(64) NOT NULL,
        name_key varchar(128) NOT NULL DEFAULT '',
        creator_id integer NULL,
        disable bool NOT NULL DEFAULT 0,
        builtin bool NOT NULL DEFAULT 0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS role_permission_assignment (
        id integer NOT NULL PRIMARY KEY AUTOINCREMENT,
        role_id integer NOT NULL,
        permission_code_id integer NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS user_role_assignment (
        id integer NOT NULL PRIMARY KEY AUTOINCREMENT,
        user_id integer NOT NULL,
        role_id integer NOT NULL
    )
    """,
)

_LEGACY_TABLES: tuple[str, ...] = (
    "user_role_assignment",
    "role_permission_assignment",
    "role",
)


def _create_legacy_tables() -> None:
    """建出旧版权限表（已从正式迁移删除，测试自行重建最小列集）。"""
    with connection.cursor() as cursor:
        for statement in _LEGACY_DDL:
            cursor.execute(statement)


def _drop_legacy_tables() -> None:
    """删除测试自建的旧版权限表，避免污染后续用例。"""
    with connection.cursor() as cursor:
        for table in _LEGACY_TABLES:
            cursor.execute(f"DROP TABLE IF EXISTS {table}")


@pytest.mark.integration
class PermissionMigrationTest(TransactionTestCase):
    """LP 权限目录同步与旧表迁移的幂等性、隔离性测试。"""

    reset_sequences = True

    def _make_registry(self, specs: list[PermissionSpec]) -> ModuleManifestRegistry:
        """构建仅含指定 PermissionSpec 的 registry。"""
        manifest = ModuleManifest(
            module_id="test_module",
            label="Test",
            permissions=tuple(specs),
        )
        return ModuleManifestRegistry(manifests=(manifest,))

    def _spec(self, code: str, *, module_id: str = "test_module") -> PermissionSpec:
        """构造一条测试用权限规格。"""
        return PermissionSpec(
            code=code,
            module_id=module_id,
            category_id="test",
            label_key=f"{code}.label",
            description_key=f"{code}.desc",
            risk_level="read",
            default_roles=["admin"],
        )

    def _create_user(self, suffix: str) -> User:
        """建一个独立命名的测试用户（passwordSalt 唯一，避免唯一键冲突）。"""
        return User.objects.create(
            userName=f"lp-migration-{suffix}",
            realName=f"LP Migration {suffix}",
            email=f"lp-migration-{suffix}@test.local",
            password="unused-test-hash",
            passwordSalt=f"lp-migration-salt-{suffix}",
            disable=False,
            isNewUser=False,
        )

    def _insert_legacy_rows(self, *, user_ids: tuple[int, ...]) -> None:
        """写入旧版角色、角色权限、用户角色三张表的最小数据集。"""
        code_admin, _ = PermissionCode.objects.get_or_create(
            code="manageUser",
            defaults={"module_id": "user_manager", "active": True},
        )
        code_node, _ = PermissionCode.objects.get_or_create(
            code="viewAllNode",
            defaults={"module_id": "node_manager", "active": True},
        )
        with connection.cursor() as cursor:
            cursor.execute(
                "INSERT INTO role (key, name, name_key, creator_id, disable, builtin) "
                "VALUES ('legacy_ops', '旧运维组', 'permission.group.legacyOps', NULL, 0, 0)"
            )
            role_id = cursor.lastrowid
            for permission_id in (code_admin.id, code_node.id):
                cursor.execute(
                    "INSERT INTO role_permission_assignment (role_id, permission_code_id) "
                    "VALUES (%s, %s)",
                    [role_id, permission_id],
                )
            for user_id in user_ids:
                cursor.execute(
                    "INSERT INTO user_role_assignment (user_id, role_id) VALUES (%s, %s)",
                    [user_id, role_id],
                )

    def test_sync_tables_creates_permission_code_and_builtin_groups(self):
        """sync_tables 落权限码，并按蓝图建出全部内置权限组与组节点。"""
        service = PermissionSeedService(self._make_registry([self._spec("test.perm.v1")]))

        service.sync_tables()

        permission = PermissionCode.objects.get(code="test.perm.v1")
        self.assertEqual(permission.module_id, "test_module")
        self.assertTrue(permission.active)

        self.assertEqual(
            set(PermissionGroup.objects.values_list("key", flat=True)),
            {blueprint.key for blueprint in DEFAULT_GROUPS},
        )
        admin_group = PermissionGroup.objects.get(key="admin")
        self.assertTrue(admin_group.builtin)
        self.assertTrue(
            GroupPermissionNode.objects.filter(
                group=admin_group, node="node.*", value=True, context_hash="global"
            ).exists()
        )

    def test_include_all_group_receives_wildcard_permission_and_node(self):
        """super_admin 蓝图 include_all 不依赖测试 registry 显式声明 ``*``。"""
        service = PermissionSeedService(self._make_registry([]))

        service.sync_tables()

        self.assertTrue(PermissionCode.objects.filter(code="*").exists())
        super_admin = PermissionGroup.objects.get(key="super_admin")
        self.assertTrue(
            GroupPermissionNode.objects.filter(
                group=super_admin, node="*", value=True, context_hash="global"
            ).exists()
        )

    def test_sync_tables_is_idempotent(self):
        """重复同步不产生重复权限码、组、组节点或成员关系。"""
        service = PermissionSeedService(self._make_registry([self._spec("test.perm.idem")]))

        service.sync_tables()
        first = (
            PermissionCode.objects.filter(code="test.perm.idem").count(),
            PermissionGroup.objects.count(),
            GroupPermissionNode.objects.count(),
        )

        service.sync_tables()
        second = (
            PermissionCode.objects.filter(code="test.perm.idem").count(),
            PermissionGroup.objects.count(),
            GroupPermissionNode.objects.count(),
        )

        self.assertEqual(first, second)
        self.assertEqual(first[0], 1)

    def test_sync_tables_removes_stale_manifest_permissions_for_managed_modules(self):
        """同步清理 registry 托管模块下已删除的权限，保留人工维护的其他模块权限。"""
        active_spec = self._spec("test.perm.active")
        stale = PermissionCode.objects.create(
            code="test.perm.stale",
            module_id="test_module",
            category_id="test",
            label_key="test.perm.stale",
            description_key="stale permission",
            risk_level="read",
        )
        manual = PermissionCode.objects.create(
            code="manual.perm.keep",
            module_id="manual_module",
            category_id="manual",
            label_key="manual.perm.keep",
            description_key="manual permission",
            risk_level="read",
        )

        PermissionSeedService(self._make_registry([active_spec])).sync_tables()

        self.assertTrue(PermissionCode.objects.filter(code="test.perm.active").exists())
        self.assertFalse(PermissionCode.objects.filter(code="test.perm.stale").exists())
        self.assertFalse(GroupPermissionNode.objects.filter(node=stale.code).exists())
        self.assertTrue(PermissionCode.objects.filter(pk=manual.pk).exists())

    def test_get_group_raises_clear_error_for_unknown_key(self):
        """未知权限组 key 抛出可读错误。"""
        service = PermissionSeedService(self._make_registry([]))
        PermissionSeedService(self._make_registry([])).sync_tables()

        with self.assertRaisesRegex(ValueError, "权限组不存在: missing-group"):
            service.get_group("missing-group")

    def test_assign_user_group_requires_persisted_user(self):
        """未持久化用户不能被分配权限组。"""
        service = PermissionSeedService(self._make_registry([]))
        PermissionSeedService(self._make_registry([])).sync_tables()

        with self.assertRaisesRegex(ValueError, "用户不存在"):
            service.assign_user_group(None, "super_admin")

    def test_legacy_tables_migrate_to_lp_groups_nodes_and_memberships(self):
        """旧角色表迁移后，LP 组、组节点与成员关系与旧权限语义一致。"""
        _create_legacy_tables()
        self.addCleanup(_drop_legacy_tables)
        user = self._create_user("member")
        self._insert_legacy_rows(user_ids=(user.id,))

        result = migrate_legacy_permissions_to_lp()

        self.assertTrue(result.detected)
        self.assertTrue(result.migrated)
        self.assertEqual(result.groups_migrated, 1)
        self.assertEqual(result.memberships_migrated, 1)

        group = PermissionGroup.objects.get(key="legacy_ops")
        self.assertEqual(group.name, "旧运维组")
        self.assertFalse(group.builtin)
        self.assertEqual(
            set(
                GroupPermissionNode.objects.filter(
                    group=group, context_hash="global"
                ).values_list("node", flat=True)
            ),
            {"user.*", "node.view", "node.view_all", "node.telemetry.read", "node.process.read"},
        )
        self.assertTrue(
            UserGroupMembership.objects.filter(
                user=user, group=group, context_hash="global"
            ).exists()
        )

    def test_legacy_migration_is_idempotent(self):
        """重复执行旧表迁移不产生重复组、组节点或成员关系。"""
        _create_legacy_tables()
        self.addCleanup(_drop_legacy_tables)
        user = self._create_user("repeat")
        self._insert_legacy_rows(user_ids=(user.id,))

        migrate_legacy_permissions_to_lp()
        first = (
            PermissionGroup.objects.count(),
            GroupPermissionNode.objects.count(),
            UserGroupMembership.objects.count(),
        )

        second_result = migrate_legacy_permissions_to_lp()

        self.assertEqual(
            (
                PermissionGroup.objects.count(),
                GroupPermissionNode.objects.count(),
                UserGroupMembership.objects.count(),
            ),
            first,
        )
        self.assertEqual(second_result.groups_migrated, 0)
        self.assertEqual(second_result.nodes_migrated, 0)
        self.assertEqual(second_result.memberships_migrated, 0)

    def test_legacy_migration_dry_run_writes_nothing(self):
        """dry_run 只统计不落库。"""
        _create_legacy_tables()
        self.addCleanup(_drop_legacy_tables)
        user = self._create_user("dryrun")
        self._insert_legacy_rows(user_ids=(user.id,))

        result = migrate_legacy_permissions_to_lp(dry_run=True)

        self.assertTrue(result.detected)
        self.assertFalse(result.migrated)
        self.assertEqual(result.groups_migrated, 1)
        self.assertEqual(result.memberships_migrated, 1)
        self.assertFalse(PermissionGroup.objects.filter(key="legacy_ops").exists())
        self.assertFalse(UserGroupMembership.objects.filter(user=user).exists())

    def test_legacy_migration_skips_unknown_users(self):
        """旧表里指向不存在用户的成员关系被跳过，不落悬空成员。"""
        _create_legacy_tables()
        self.addCleanup(_drop_legacy_tables)
        self._insert_legacy_rows(user_ids=(987654,))

        result = migrate_legacy_permissions_to_lp()

        self.assertEqual(result.memberships_migrated, 0)
        self.assertFalse(UserGroupMembership.objects.exists())
        self.assertTrue(PermissionGroup.objects.filter(key="legacy_ops").exists())

    def test_legacy_migration_reports_not_detected_without_legacy_tables(self):
        """旧表不存在时判定未检测到，且不写任何 LP 数据。"""
        _drop_legacy_tables()

        self.assertFalse(has_legacy_permission_tables())
        result = migrate_legacy_permissions_to_lp()

        self.assertFalse(result.detected)
        self.assertFalse(result.migrated)
        self.assertFalse(PermissionGroup.objects.exists())


@pytest.mark.integration
def test_upgrade_from_0014_to_head_preserves_roles_assignments_and_fks():
    """P0-01 回归：使用独立子进程和真实 MigrationExecutor 验证 0014 -> 最新迁移链路不丢失旧角色/授权/外键数据。"""
    import os
    import subprocess
    import sys
    import tempfile
    from pathlib import Path

    script = """
import os
from pathlib import Path
from django.db import connections
from django.db.migrations.executor import MigrationExecutor
import django

django.setup()
conn = connections["default"]
executor = MigrationExecutor(conn)
pre_targets = [
    t for t in [
        ("permission_manager", "0014_case_insensitive_unique_constraints"),
        ("agent", "0021_agentmcpcredential"),
        ("core_llm", "0002_llmmodelgrant"),
        ("auth", "0001_initial"),
        ("user_manager", "0005_user_nullable_identity_constraints"),
    ]
    if t in executor.loader.graph.nodes
]
executor.migrate(pre_targets)

pre_apps = executor.loader.project_state(pre_targets).apps
UserModel = pre_apps.get_model("user_manager", "User")
RoleModel = pre_apps.get_model("permission_manager", "Role")
PermCodeModel = pre_apps.get_model("permission_manager", "PermissionCode")
RolePermModel = pre_apps.get_model("permission_manager", "RolePermissionAssignment")
UserRoleModel = pre_apps.get_model("permission_manager", "UserRoleAssignment")
AgentRolePermModel = pre_apps.get_model("agent", "AgentRolePermission")
LlmGrantModel = pre_apps.get_model("core_llm", "LlmModelGrant")
LlmProviderModel = pre_apps.get_model("core_llm", "LlmProvider")

admin_u = UserModel.objects.create(
    id=1, userName="admin", realName="Admin", email="a@test.com", password="x", passwordSalt="s1"
)
ops_u = UserModel.objects.create(
    id=7, userName="ops", realName="Ops", email="o@test.com", password="x", passwordSalt="s2"
)
r_super = RoleModel.objects.create(
    id=1, key="super_admin", name="超级管理员", builtin=True, disable=False
)
r_ops = RoleModel.objects.create(
    id=42, key="custom_ops", name="自定义运维", builtin=False, disable=False
)
p_view = PermCodeModel.objects.create(
    code="viewAllNode", module_id="node_manager", category_id="nodes", active=True
)
p_inactive = PermCodeModel.objects.create(
    code="changeSettings", module_id="setting", category_id="settings", active=False
)
RolePermModel.objects.create(role=r_ops, permission_code=p_view)
RolePermModel.objects.create(role=r_ops, permission_code=p_inactive)
UserRoleModel.objects.create(user=admin_u, role=r_super)
UserRoleModel.objects.create(user=ops_u, role=r_ops)
AgentRolePermModel.objects.create(role=r_ops)
LlmProviderModel.objects.create(
    provider_key="test-openai", display_name="TestProvider", connector_id="openai", base_url="https://api.example.com"
)
LlmGrantModel.objects.create(provider_key="test-openai", role=r_ops, model_name="gpt-test")

executor = MigrationExecutor(conn)
head_targets = [
    node for node in executor.loader.graph.leaf_nodes()
    if node[0] in ("permission_manager", "agent", "core_llm")
]
executor.migrate(head_targets)

post_apps = executor.loader.project_state(head_targets).apps
PostGroup = post_apps.get_model("permission_manager", "PermissionGroup")
PostGroupNode = post_apps.get_model("permission_manager", "GroupPermissionNode")
PostMembership = post_apps.get_model("permission_manager", "UserGroupMembership")
PostMigState = post_apps.get_model("permission_manager", "PermissionMigrationState")
PostAgentRolePerm = post_apps.get_model("agent", "AgentRolePermission")
PostLlmGrant = post_apps.get_model("core_llm", "LlmModelGrant")

assert PostGroup.objects.filter(id=1, key="super_admin").exists()
assert PostGroup.objects.filter(id=42, key="custom_ops").exists()
assert PostGroupNode.objects.filter(group_id=1, node="*").exists()
assert PostGroupNode.objects.filter(group_id=42, node="node.view_all").exists()
assert not PostGroupNode.objects.filter(group_id=42, node="setting.*").exists()
assert PostMembership.objects.filter(user_id=1, group_id=1).exists()
assert PostMembership.objects.filter(user_id=7, group_id=42).exists()
assert PostAgentRolePerm.objects.filter(role_id=42).exists()
assert PostLlmGrant.objects.filter(role_id=42).exists()
assert PostMigState.objects.filter(key="legacy_role_v1_to_lp").exists()
print("UPGRADE_CHAIN_OK")
"""

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)
        db_file = tmp_path / "upgrade.sqlite3"
        settings_file = tmp_path / "temp_upgrade_settings.py"
        settings_file.write_text(
            "from Tenon.settings import *\n"
            f"DATABASES['default']['NAME'] = r'{db_file}'\n",
            encoding="utf-8",
        )
        env = dict(os.environ)
        env["DJANGO_SETTINGS_MODULE"] = "temp_upgrade_settings"
        env["DEBUG"] = "True"
        env["SKIP_READY_DB_ACCESS"] = "1"
        env["PYTHONPATH"] = f"{tmpdir}{os.pathsep}{os.getcwd()}"
        proc = subprocess.run(
            [sys.executable, "-c", script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"stdout={proc.stdout}\\nstderr={proc.stderr}"
        assert "UPGRADE_CHAIN_OK" in proc.stdout
