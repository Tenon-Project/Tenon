"""LuckPerms 架构权限引擎、服务、防提权守卫与插件 4 语言覆盖测试。"""
from __future__ import annotations

from datetime import timedelta
import glob
import yaml

from django.test import TestCase, override_settings
from django.utils import timezone

from src.apps.auth.service import get_permission_snapshot, invalidate_all
from src.apps.permission_manager.engine import (
    compile_user_snapshot,
    match_node_specificity,
    resolve_permission,
    validate_contexts,
    validate_node_pattern,
)
from src.apps.permission_manager.models import (
    GroupInheritance,
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
    UserPermissionNode,
)
from src.apps.permission_manager.services.group_service import (
    PermissionServiceError,
    create_group,
    replace_or_patch_group_nodes,
    update_group_parents,
)
from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService
from src.apps.permission_manager.services.track_service import move_user_on_track
from src.apps.user_manager.models import User


class LPWildcardMatcherTests(TestCase):
    """LP 通配符匹配特异度与节点/上下文校验测试。"""

    def test_specificity_hierarchy(self):
        """验证精确、段级通配、子树通配与全局通配的特异度分级。"""
        self.assertEqual(match_node_specificity("node.file.read", "node.file.read"), 1000)
        self.assertEqual(match_node_specificity("node.*.read", "node.file.read"), 520)
        self.assertEqual(match_node_specificity("node.file.*", "node.file.read"), 120)
        self.assertEqual(match_node_specificity("node.*", "node.file.read"), 110)
        self.assertEqual(match_node_specificity("*", "node.file.read"), 1)
        self.assertIsNone(match_node_specificity("node.file.*", "node.files.read"))
        self.assertIsNone(match_node_specificity("node.*.read", "node.file.write"))

    def test_node_and_context_validation(self):
        """验证节点表达式与上下文键值对的合法与非法场景校验。"""
        self.assertEqual(validate_node_pattern("plugin.sample-plugin.*.read"), "plugin.sample-plugin.*.read")
        self.assertEqual(validate_node_pattern("*"), "*")
        with self.assertRaises(ValueError):
            validate_node_pattern("node..read")
        with self.assertRaises(ValueError):
            validate_node_pattern("node.read;drop")
        self.assertEqual(validate_contexts({"node_group": "12"}), {"node_group": "12"})
        with self.assertRaises(ValueError):
            validate_contexts({"unknown_ctx": "1"})
        with self.assertRaises(ValueError):
            validate_contexts({"node_group": "not-an-int"})


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}
)
class LPResolverAndServiceTests(TestCase):
    """LP 权限解析器、继承覆写、环检测、防提权与轨道服务测试。"""

    def setUp(self):
        """初始化内置权限组及超管、管理员、普通用户测试账号。"""
        invalidate_all()
        self.seed = PermissionSeedService()
        self.seed.sync_tables(apply_default_groups=True)

        self.super_user = User.objects.create(
            userName="lp_super",
            realName="Super",
            email="lp_super@example.com",
            password="hash",
            passwordSalt="salt_super_01",
        )
        self.seed.assign_user_group(self.super_user, "super_admin")

        self.admin_user = User.objects.create(
            userName="lp_admin",
            realName="Admin",
            email="lp_admin@example.com",
            password="hash",
            passwordSalt="salt_admin_02",
        )
        self.seed.assign_user_group(self.admin_user, "admin")

        self.normal_user = User.objects.create(
            userName="lp_user",
            realName="Normal",
            email="lp_user@example.com",
            password="hash",
            passwordSalt="salt_user_03",
        )
        self.seed.assign_user_group(self.normal_user, "user")

    def test_builtin_inheritance_and_negation(self):
        """验证内置组继承链与显式拒绝节点覆盖通配符。"""
        # admin 继承 operator -> user，持有 node.* 且显式拒绝 node.terminal.pivot
        snap = compile_user_snapshot(self.admin_user.id)
        self.assertTrue(resolve_permission(snap, "node.file.delete").allowed)
        self.assertTrue(resolve_permission(snap, "screen.read").allowed)
        dec = resolve_permission(snap, "node.terminal.pivot")
        self.assertFalse(dec.allowed)
        self.assertEqual(dec.matched_rule.node, "node.terminal.pivot")
        self.assertFalse(dec.matched_rule.value)

    def test_user_direct_override_beats_group_node(self):
        """验证用户直授节点在匹配上下文中覆盖组节点且精确拒绝优先。"""
        UserPermissionNode.objects.create(
            user=self.normal_user,
            node="node.file.*",
            value=True,
            contexts={"node_group": "7"},
        )
        UserPermissionNode.objects.create(
            user=self.normal_user,
            node="node.file.delete",
            value=False,
            contexts={"node_group": "7"},
        )
        snap = compile_user_snapshot(self.normal_user.id)
        # 全局上下文不匹配
        self.assertFalse(resolve_permission(snap, "node.file.read", {}).allowed)
        # node_group=7 上下文允许 read，但精确拒绝 delete
        self.assertTrue(resolve_permission(snap, "node.file.read", {"node_group": "7"}).allowed)
        self.assertFalse(resolve_permission(snap, "node.file.delete", {"node_group": "7"}).allowed)

    def test_expired_node_is_ignored(self):
        """验证已过期的用户直授权限节点在解析时被忽略。"""
        UserPermissionNode.objects.create(
            user=self.normal_user,
            node="node.power.reboot",
            value=True,
            expires_at=timezone.now() - timedelta(seconds=5),
        )
        snap = compile_user_snapshot(self.normal_user.id)
        self.assertFalse(resolve_permission(snap, "node.power.reboot").allowed)

    def test_cycle_detection_blocks_inheritance_loop(self):
        """验证继承环检测能够阻止保存循环继承关系。"""
        g_a = create_group(self.super_user, name="Group A", key="group_a", weight=150)
        g_b = create_group(self.super_user, name="Group B", key="group_b", weight=160, parent_ids=[g_a.id])
        with self.assertRaises(PermissionServiceError) as ctx:
            update_group_parents(self.super_user, g_a.id, [{"parentId": g_b.id, "contexts": {}}])
        self.assertEqual(ctx.exception.code, "INHERITANCE_CYCLE")

    def test_anti_escalation_weight_and_wildcard_ceiling(self):
        """验证非超管不能创建同权组或授予超出自身范围的通配节点。"""
        # admin_user (weight=500) 不能创建 weight >= 500 的组
        with self.assertRaises(PermissionServiceError) as ctx:
            create_group(self.admin_user, name="Too Heavy", key="too_heavy", weight=500)
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")

        # admin_user 不能授予自己不具备的 node.terminal.pivot 或 *
        low_group = create_group(self.admin_user, name="Low Group", key="low_group", weight=200)
        with self.assertRaises(PermissionServiceError) as ctx:
            replace_or_patch_group_nodes(
                self.admin_user,
                low_group.id,
                upsert=[{"node": "*", "value": True}],
            )
        self.assertEqual(ctx.exception.code, "PERMISSION_ESCALATION_DENIED")

    def test_track_promote_and_demote(self):
        """验证用户在默认晋升轨道上的升/降级流转。"""
        from src.apps.permission_manager.models import PermissionTrack

        track = PermissionTrack.objects.get(key="default_staff")
        res = move_user_on_track(self.super_user, track.id, self.normal_user.id, direction="promote")
        self.assertEqual(res["fromGroupKey"], "user")
        self.assertEqual(res["toGroupKey"], "operator")
        res2 = move_user_on_track(self.super_user, track.id, self.normal_user.id, direction="demote")
        self.assertEqual(res2["toGroupKey"], "user")

    def test_builtin_manifest_4_locale_i18n_coverage(self):
        """验证内置插件清单权限项均具备合法风险等级与四语言标签。"""
        import subprocess
        from pathlib import Path

        yaml_paths = sorted(
            p for p in glob.glob("src/plugins/**/plugin.yaml", recursive=True)
            if "/venv/" not in p and "/node_modules/" not in p
        )
        if Path(".git").exists():
            tracked = subprocess.run(
                ["git", "ls-files", "--cached", "--recurse-submodules", "src/plugins"],
                capture_output=True,
                text=True,
                check=False,
            )
            if tracked.returncode == 0 and tracked.stdout.strip():
                tracked_manifests = {line.strip() for line in tracked.stdout.splitlines() if line.strip().endswith("/plugin.yaml")}
                yaml_paths = [p for p in yaml_paths if p in tracked_manifests]
        total = 0
        for path in yaml_paths:
            data = yaml.safe_load(open(path, encoding="utf-8")) or {}
            for item in data.get("permission_items") or []:
                total += 1
                self.assertIn(item.get("risk_level"), {"read", "write", "admin", "danger"}, path)
                label = item.get("label")
                self.assertIsInstance(label, dict, path)
                for loc in ("zh-CN", "en", "ja", "zh-TW"):
                    self.assertTrue(label.get(loc), f"Missing {loc} label in {path}: {item}")
        self.assertGreaterEqual(total, 75)
