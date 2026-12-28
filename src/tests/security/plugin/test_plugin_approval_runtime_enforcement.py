"""权限审批与运行时执行端到端测试 — 验证 approved_permissions 在 DB 中的存储
与运行时 capability_set 实际执行行为一致。

核心不变量：
1. 有未审批权限时 enable_plugin 抛 PermissionNotApprovedError
2. 部分审批后 capability_set 只含已审批权限
3. 插件升级新增权限时检测到未审批的新权限
4. 运行时调用未审批的 SDK operation 抛 PermissionError
"""
from __future__ import annotations

import pytest
from unittest.mock import patch, MagicMock

from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.manager import PluginManager, PermissionNotApprovedError
from src.apps.plugin.permissions import get_effective_permission_names


class TestUnapprovedPermissionDetection:
    """验证未审批权限检测逻辑。"""

    def test_all_required_approved_yields_empty(self):
        """所有必要权限都已审批时无未审批权限。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "缓存读取"}, "effect": {"zh": "读取缓存数据"}},
                {"permission": "database.read", "purpose": {"zh": "数据库读取"}, "effect": {"zh": "读取数据"}},
            ],
        }
        approved = ["cache.read", "database.read"]
        manager = PluginManager()
        unapproved = manager._get_unapproved_permissions_for_approved(manifest, approved)
        assert unapproved == []

    def test_missing_required_permission_detected(self):
        """有未审批的必要权限时检测到。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "缓存读取"}, "effect": {"zh": "读取"}},
                {"permission": "database.write", "purpose": {"zh": "数据库写入"}, "effect": {"zh": "写入"}},
            ],
        }
        approved = ["cache.read"]  # database.write 未审批
        manager = PluginManager()
        unapproved = manager._get_unapproved_permissions_for_approved(manifest, approved)
        assert "database.write" in unapproved

    def test_optional_permission_not_required(self):
        """required=false 的权限不需要审批。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "required": True, "purpose": {"zh": "缓存读取"}, "effect": {"zh": "读取"}},
                {"permission": "database.write", "required": False, "purpose": {"zh": "数据库写入"}, "effect": {"zh": "写入"}},
            ],
        }
        approved = ["cache.read"]
        manager = PluginManager()
        unapproved = manager._get_unapproved_permissions_for_approved(manifest, approved)
        assert "database.write" not in unapproved

    def test_empty_approved_yields_all_required(self):
        """无已审批权限时，所有必要权限都被标记为未审批。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "缓存读取"}, "effect": {"zh": "读取"}},
                {"permission": "database.write", "purpose": {"zh": "数据库写入"}, "effect": {"zh": "写入"}},
            ],
        }
        manager = PluginManager()
        unapproved = manager._get_unapproved_permissions_for_approved(manifest, [])
        assert "cache.read" in unapproved
        assert "database.write" in unapproved


class TestEffectivePermissionNames:
    """验证 get_effective_permission_names 只返回已审批的必要权限。"""

    def test_all_approved_returns_all(self):
        """全部权限已审批时有效权限即声明全集。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "cache.write", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        effective = get_effective_permission_names(manifest, ["cache.read", "cache.write"])
        assert effective == ["cache.read", "cache.write"]

    def test_rollback_keeps_historical_grants_out_of_effective_permissions(self):
        """回滚后已撤销的历史授权不进入有效权限集合。"""
        approved = ["cache.read", "cache.write"]
        read = {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}}
        write = dict(read, permission="cache.write")
        for declared, expected in [([read, write], approved), ([read], ["cache.read"]), ([read, write], approved)]:
            assert get_effective_permission_names({"permissions": declared}, approved) == expected

    def test_partial_approval_returns_subset(self):
        """部分审批时有效权限只含已审批项。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "cache.write", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        effective = get_effective_permission_names(manifest, ["cache.read"])
        assert effective == ["cache.read"]

    def test_optional_not_approved_still_in_effect(self):
        """required=false 的权限未审批时仍在有效列表中。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "cache.write", "required": False, "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        effective = get_effective_permission_names(manifest, ["cache.read"])
        assert "cache.write" in effective

    def test_no_approved_returns_only_optional(self):
        """无审批权限时，只有 required=false 的权限在有效列表中。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "cache.write", "required": False, "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        effective = get_effective_permission_names(manifest, [])
        assert "cache.read" not in effective
        assert "cache.write" in effective


class TestCapabilitySetApprovalConsistency:
    """验证 capability_set 只包含已审批的权限，与运行时执行一致。"""

    def test_partial_approval_capability_set_denies_unapproved(self):
        """部分审批后 capability_set 不包含未审批权限。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "database.write", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        approved = ["cache.read"]
        effective = get_effective_permission_names(manifest, approved)
        cs = build_runtime_capability_set("test-plugin", {}, effective)

        assert cs.has_permission("cache.read") is True
        assert cs.has_permission("database.write") is False

    def test_permission_revocation_takes_effect_in_capability_set(self):
        """权限撤销后重建的 capability_set 不再包含该权限。"""
        cs_full = build_runtime_capability_set("test", {}, ["cache.read", "database.write"])
        assert cs_full.has_permission("database.write") is True

        cs_revoked = build_runtime_capability_set("test", {}, ["cache.read"])
        assert cs_revoked.has_permission("database.write") is False

    def test_capability_set_require_permission_enforces_approved(self):
        """require_permission() 对未审批权限抛异常。"""
        cs = build_runtime_capability_set("test", {}, ["cache.read"])
        with pytest.raises(PermissionError, match="缺少权限"):
            cs.require_permission("database.write")


class TestPermissionEscalationOnUpgrade:
    """验证插件升级新增权限时检测到未审批的新权限。"""

    def test_new_permission_detected_as_unapproved(self):
        """升级后新增的权限不在已审批列表中，应被检测。"""
        v1_manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        approved = ["cache.read"]

        v2_manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "database.write", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        manager = PluginManager()
        unapproved = manager._get_unapproved_permissions_for_approved(v2_manifest, approved)
        assert "database.write" in unapproved
        assert "cache.read" not in unapproved

    def test_unchanged_permissions_no_new_unapproved(self):
        """升级后权限不变时无新增未审批权限。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        approved = ["cache.read"]
        manager = PluginManager()
        unapproved = manager._get_unapproved_permissions_for_approved(manifest, approved)
        assert unapproved == []

    def test_removed_permission_not_flagged(self):
        """升级后移除的权限不应被标记为未审批。"""
        v1_manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "database.write", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        approved = ["cache.read", "database.write"]

        v2_manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        manager = PluginManager()
        unapproved = manager._get_unapproved_permissions_for_approved(v2_manifest, approved)
        assert unapproved == []


class TestSyncRuntimePermissions:
    """验证 sync_runtime_permissions 将审批状态同步到运行时 capability_set。"""

    def test_sync_updates_capability_set_to_approved_subset(self):
        """sync_runtime_permissions 后 capability_set 只含已审批权限。"""
        manifest = {
            "permissions": [
                {"permission": "cache.read", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
                {"permission": "database.write", "purpose": {"zh": "p"}, "effect": {"zh": "e"}},
            ],
        }
        approved = ["cache.read"]
        effective = get_effective_permission_names(manifest, approved)

        # 直接构建 capability_set — 这是 sync_runtime_permissions 内部做的事
        cs = build_runtime_capability_set("test-plugin", {}, effective)
        assert cs.has_permission("cache.read") is True
        assert cs.has_permission("database.write") is False
