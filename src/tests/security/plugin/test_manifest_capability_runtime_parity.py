"""manifest 声明与运行时执行一致性测试 — 验证 manifest 中声明的权限/capability
与 RuntimeCapabilitySet 实际检查的行为一致。

核心不变量：manifest 声明的权限经 build_runtime_capability_set() 转换后，
在 has_permission()/require_permission() 等运行时检查中行为完全一致，
不会出现"声明了但运行时不生效"或"运行时允许但未声明"的合规漏洞。
"""
from __future__ import annotations

import os

import pytest

from src.apps.plugin.core.capabilities import (
    FilePathGrant,
    NetworkEgressGrant,
    NodeScopeGrant,
    PluginCallGrant,
    RuntimeCapabilitySet,
    build_runtime_capability_set,
)
from src.apps.plugin.core.runtime_profiles import (
    CONTAINER_ISOLATED,
    IN_PROCESS_RESTRICTED,
    MANIFEST_ONLY,
    TRUSTED_BUILTIN,
    WORKER_ISOLATED,
    select_runtime_profile,
)
from src.apps.plugin.permissions import PLUGIN_PERMISSIONS, is_known_plugin_permission


class TestManifestPermissionCapabilityParity:
    """验证 manifest 声明的权限与 capability_set.permissions 完全一致。"""

    def test_manifest_permissions_match_capability_set(self):
        """manifest 中声明的权限应原样保存在 capability_set.permissions 中。"""
        manifest_perms = [
            "cache.read", "cache.write", "database.read", "network.access",
            "plugin.api:target.list", "file.path:/data/app",
        ]
        cs = build_runtime_capability_set("test", {}, manifest_perms)
        assert cs.permissions == frozenset(manifest_perms)

    def test_capability_set_denies_unapproved(self):
        """未在 permissions 中声明的权限在 has_permission() 返回 False。"""
        cs = build_runtime_capability_set("test", {}, ["cache.read"])
        assert cs.has_permission("cache.write") is False
        assert cs.has_permission("database.read") is False

    def test_permission_revocation_takes_effect(self):
        """移除某个权限后重新构建的 capability_set 不再包含该权限。"""
        full_perms = ["cache.read", "cache.write", "database.read"]
        cs_full = build_runtime_capability_set("test", {}, full_perms)
        assert cs_full.has_permission("cache.write") is True

        # 模拟审批流程移除 cache.write
        reduced_perms = ["cache.read", "database.read"]
        cs_reduced = build_runtime_capability_set("test", {}, reduced_perms)
        assert cs_reduced.has_permission("cache.write") is False

    def test_capability_set_from_approved_subset(self):
        """DB approved_permissions 子集构建的 capability_set 不含未审批权限。"""
        manifest_perms = ["cache.read", "cache.write", "database.write"]
        approved_only = ["cache.read"]  # 管理员只审批了 cache.read
        cs = build_runtime_capability_set("test", {}, approved_only)
        assert cs.has_permission("cache.read") is True
        assert cs.has_permission("cache.write") is False
        assert cs.has_permission("database.write") is False

    def test_all_known_plugin_permissions_are_valid_grants(self):
        """PLUGIN_PERMISSIONS 中每个已知权限都能在 capability_set 中正确匹配。"""
        for perm in PLUGIN_PERMISSIONS:
            cs = build_runtime_capability_set("test", {}, [perm])
            assert cs.has_permission(perm), f"已知权限 {perm} 在 capability_set 中无法匹配自身"

    def test_wildcard_permission_grants_all(self):
        """'*' 权限在 capability_set 中覆盖所有已知权限检查。"""
        cs = build_runtime_capability_set("test", {}, ["*"])
        for perm in PLUGIN_PERMISSIONS:
            assert cs.has_permission(perm), f"'*' 权限未能覆盖 {perm}"


class TestNetworkEgressGrantParity:
    """验证 manifest network.egress 声明与 grant 一致，且运行时只允许声明的 host。"""

    def test_egress_grant_matches_manifest(self):
        """清单声明的出站规则逐项落到 grant 上。"""
        manifest = {
            "network": {
                "egress": [
                    {
                        "name": "api_server",
                        "schemes": ["https"],
                        "hosts": ["api.example.com"],
                        "methods": ["GET", "POST"],
                        "timeout_seconds": 15,
                        "max_response_bytes": 2048,
                    },
                ],
            },
        }
        cs = build_runtime_capability_set("test", manifest, ["network.access"])
        assert len(cs.network_egress) == 1
        grant = cs.get_network_egress("api_server")
        assert grant is not None
        assert grant.hosts == ("api.example.com",)
        assert grant.schemes == ("https",)
        assert grant.methods == ("GET", "POST")

    def test_undeclared_egress_name_returns_none(self):
        """未声明的 egress 名称在运行时返回 None。"""
        cs = build_runtime_capability_set("test", {}, ["network.access"])
        assert cs.get_network_egress("nonexistent") is None


class TestNodeScopeGrantParity:
    """验证 manifest node_scope 声明与 grant 一致。"""

    def test_node_scope_all_nodes_matches_permission(self):
        """node.info 权限 → all_nodes=True，运行时检查一致。"""
        cs = build_runtime_capability_set("test", {}, ["node.info"])
        assert cs.node_scope.all_nodes is True

    def test_node_scope_can_command_matches_permission(self):
        """node.command 权限 → can_command=True，运行时检查一致。"""
        cs = build_runtime_capability_set("test", {}, ["node.command"])
        assert cs.node_scope.can_command is True

    def test_node_scope_explicit_nodes(self):
        """显式声明的节点与组原样保留在 node_scope 中。"""
        manifest = {"node_scope": {"nodes": ["uuid-a", "uuid-b"], "groups": ["group-x"]}}
        cs = build_runtime_capability_set("test", manifest, ["node.info"])
        assert cs.node_scope.nodes == ("uuid-a", "uuid-b")
        assert cs.node_scope.groups == ("group-x",)

    def test_no_node_scope_yields_defaults(self):
        """未声明 node_scope 时各项为安全的默认关闭值。"""
        cs = build_runtime_capability_set("test", {}, ["cache.read"])
        assert cs.node_scope.all_nodes is False
        assert cs.node_scope.can_command is False
        assert cs.node_scope.nodes == ()
        assert cs.node_scope.groups == ()


class TestRuntimeProfileParity:
    """验证不同权限组合选择正确的 RuntimeProfile。"""

    @pytest.mark.parametrize("permissions,expected_profile", [
        ([], MANIFEST_ONLY),
        (["cache.read"], MANIFEST_ONLY),
        (["database.write"], WORKER_ISOLATED),
        (["network.access"], WORKER_ISOLATED),
        (["sandbox.disable"], CONTAINER_ISOLATED),
    ])
    def test_profile_selection_matches_permissions(self, permissions, expected_profile):
        """参数化的权限组合应选中对应的 RuntimeProfile 档位。"""
        profile = select_runtime_profile("my-plugin", {}, permissions)
        assert profile.name == expected_profile, (
            f"权限 {permissions} 应选 {expected_profile}，实际选了 {profile.name}"
        )

    def test_trusted_builtin_profile(self):
        """内置可信插件选中 TRUSTED_BUILTIN 档位。"""
        profile = select_runtime_profile("2fa-totp", {}, [])
        assert profile.name == TRUSTED_BUILTIN

    def test_in_process_for_backend_hooks(self):
        """仅声明 API 路由的插件选中受限进程内档位。"""
        manifest = {"api_routes": [{"path": "test"}]}
        profile = select_runtime_profile("my-plugin", manifest, ["api.route"])
        assert profile.name == IN_PROCESS_RESTRICTED


class TestStorageQuotaParity:
    """验证 manifest storage 配额与 capability_set 一致。"""

    def test_storage_quota_from_manifest(self):
        """清单声明的存储配额逐项落到 storage_quota 上。"""
        manifest = {
            "storage": {
                "bucket_quota_bytes": 1073741824,
                "max_object_bytes": 52428800,
                "allowed_content_types": ["application/json", "text/csv"],
                "retention_days": 90,
            },
        }
        cs = build_runtime_capability_set(
            "test", manifest,
            ["plugin.storage.read", "plugin.storage.write"],
        )
        assert cs.storage_quota is not None
        assert cs.storage_quota.bucket_quota_bytes == 1073741824
        assert cs.storage_quota.max_object_bytes == 52428800
        assert cs.storage_quota.allowed_content_types == ("application/json", "text/csv")
        assert cs.storage_quota.retention_days == 90

    def test_no_storage_manifest_yields_none(self):
        """清单未声明 storage 段时 storage_quota 为 None。"""
        cs = build_runtime_capability_set("test", {}, ["plugin.storage.read"])
        assert cs.storage_quota is None


class TestPluginApiScopedPermissionParity:
    """验证 plugin.api: / plugin.hook: scoped 权限与 grant 一致。"""

    def test_api_scoped_permission_creates_grant(self):
        """plugin.api 作用域权限生成对应 capability、目标插件与可调用名的授权。"""
        cs = build_runtime_capability_set("test", {}, ["plugin.api:target.list_datasets"])
        assert len(cs.plugin_calls) == 1
        assert cs.plugin_calls[0].capability == "plugin.api"
        assert cs.plugin_calls[0].target_plugin_id == "target"
        assert cs.plugin_calls[0].callable_name == "list_datasets"

    def test_api_wildcard_creates_grant(self):
        """plugin.api 通配权限生成 callable_name 为 '*' 的授权。"""
        cs = build_runtime_capability_set("test", {}, ["plugin.api:target.*"])
        assert len(cs.plugin_calls) == 1
        assert cs.plugin_calls[0].callable_name == "*"

    def test_hook_scoped_permission_creates_grant(self):
        """plugin.hook 作用域权限生成 capability 为 plugin.hook 的授权。"""
        cs = build_runtime_capability_set("test", {}, ["plugin.hook:other.on_event"])
        assert len(cs.plugin_calls) == 1
        assert cs.plugin_calls[0].capability == "plugin.hook"

    def test_scoped_permission_runtime_match(self):
        """plugin.api:target.* 在 has_permission() 中匹配 plugin.api:target.method。"""
        cs = build_runtime_capability_set("test", {}, ["plugin.api:target.*"])
        assert cs.has_permission("plugin.api:target.list") is True
        assert cs.has_permission("plugin.api:other.list") is False
