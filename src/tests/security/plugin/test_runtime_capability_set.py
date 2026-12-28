"""RuntimeCapabilitySet 全量构建与执行测试 — 验证 manifest 声明到 frozen grants 的正确转换。

确保 build_runtime_capability_set() 从 manifest + permissions 构建的
RuntimeCapabilitySet 与运行时实际执行行为一致，消除"单元测试通过但运行时
失败"的合规检测盲区。
"""
from __future__ import annotations

import os
from dataclasses import FrozenInstanceError

import pytest

from src.apps.plugin.core.capabilities import (
    FilePathGrant,
    NetworkEgressGrant,
    NodeScopeGrant,
    PluginCallGrant,
    RuntimeCapabilitySet,
    StorageQuotaConfig,
    build_runtime_capability_set,
    _build_file_path_grants,
    _build_network_egress_grants,
    _build_plugin_call_grants,
    _build_node_scope,
    _build_storage_quota,
)
from src.apps.plugin.core.runtime_profiles import (
    CONTAINER_ISOLATED,
    IN_PROCESS_RESTRICTED,
    MANIFEST_ONLY,
    TRUSTED_BUILTIN,
    WORKER_ISOLATED,
    RuntimeProfile,
    select_runtime_profile,
)


class TestBuildFilePathGrants:
    """验证 file.path: 权限 → FilePathGrant 转换。"""

    def test_single_path_grant(self):
        """单条 file.path 权限生成读写均可的路径授权。"""
        grants = _build_file_path_grants(["file.path:/data/files"])
        assert len(grants) == 1
        assert grants[0].path == os.path.realpath("/data/files")
        assert grants[0].read is True
        assert grants[0].write is True

    def test_multiple_path_grants(self):
        """多条 file.path 权限各自生成独立授权。"""
        grants = _build_file_path_grants(["file.path:/a", "file.path:/b"])
        assert len(grants) == 2

    def test_non_path_permissions_ignored(self):
        """与文件无关的权限不产生路径授权。"""
        grants = _build_file_path_grants(["cache.read", "database.write"])
        assert len(grants) == 0

    def test_whitespace_path_resolves_to_realpath(self):
        """file.path: 后为空白时 os.path.realpath 解析为 cwd，不会跳过。"""
        grants = _build_file_path_grants(["file.path:  "])
        # 空白路径经 realpath 解析为 cwd，仍会产生 grant
        assert len(grants) == 1


class TestBuildNetworkEgressGrants:
    """验证 manifest network.egress → NetworkEgressGrant 转换。"""

    def test_full_egress_grant(self):
        """完整声明的出口逐项落到 grant 上。"""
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
                        "purpose": "查询外部 API",
                        "url": "https://api.example.com",
                    },
                ],
            },
        }
        grants = _build_network_egress_grants(manifest)
        assert len(grants) == 1
        g = grants[0]
        assert g.name == "api_server"
        assert g.schemes == ("https",)
        assert g.hosts == ("api.example.com",)
        assert g.methods == ("GET", "POST")
        assert g.timeout_seconds == 15.0
        assert g.max_response_bytes == 2048
        assert g.purpose == "查询外部 API"
        assert g.url == "https://api.example.com"

    def test_default_values(self):
        """未声明的字段回落到安全的默认值。"""
        manifest = {"network": {"egress": [{"name": "default_egress", "hosts": ["example.com"]}]}}
        grants = _build_network_egress_grants(manifest)
        g = grants[0]
        assert g.schemes == ("http", "https")
        assert g.methods == ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
        assert g.timeout_seconds == 30.0
        assert g.max_response_bytes == 10 * 1024 * 1024
        # 私网/回环访问由出口策略层 _assert_host_is_public 裁决，不依赖清单默认值。

    def test_no_name_skipped(self):
        """缺少 name 的出口声明被跳过。"""
        manifest = {"network": {"egress": [{"hosts": ["x.com"]}]}}
        grants = _build_network_egress_grants(manifest)
        assert len(grants) == 0

    def test_non_dict_entry_skipped(self):
        """非字典的出口条目被跳过。"""
        manifest = {"network": {"egress": ["not_a_dict"]}}
        grants = _build_network_egress_grants(manifest)
        assert len(grants) == 0

    def test_empty_network_yields_empty(self):
        """无 network 声明时返回空授权。"""
        grants = _build_network_egress_grants({})
        assert grants == ()


class TestBuildPluginCallGrants:
    """验证 plugin.api: / plugin.hook: 权限 → PluginCallGrant 转换。"""

    def test_scoped_api_permission(self):
        """带作用域的 plugin.api 权限解析为调用授权。"""
        grants = _build_plugin_call_grants(["plugin.api:target-plugin.list_datasets"])
        assert len(grants) == 1
        assert grants[0].capability == "plugin.api"
        assert grants[0].target_plugin_id == "target-plugin"
        assert grants[0].callable_name == "list_datasets"

    def test_wildcard_callable(self):
        """只声明目标插件时可调用名视为通配。"""
        grants = _build_plugin_call_grants(["plugin.api:target-plugin"])
        assert len(grants) == 1
        assert grants[0].callable_name == "*"

    def test_hook_permission(self):
        """插件钩子权限解析为 hook 调用授权。"""
        grants = _build_plugin_call_grants(["plugin.hook:other-plugin.on_data"])
        assert len(grants) == 1
        assert grants[0].capability == "plugin.hook"
        assert grants[0].target_plugin_id == "other-plugin"
        assert grants[0].callable_name == "on_data"

    def test_non_scoped_permissions_ignored(self):
        """与跨插件调用无关的权限不产生调用授权。"""
        grants = _build_plugin_call_grants(["database.read", "cache.write"])
        assert len(grants) == 0


class TestBuildNodeScope:
    """验证 manifest node_scope + permissions → NodeScopeGrant 转换。"""

    def test_all_nodes_from_permission(self):
        """节点信息权限隐含全节点可见。"""
        manifest = {}
        grant = _build_node_scope(manifest, ["node.info"])
        assert grant.all_nodes is True

    def test_all_nodes_from_manifest(self):
        """清单显式声明 all_nodes 时生效。"""
        manifest = {"node_scope": {"all_nodes": True}}
        grant = _build_node_scope(manifest, [])
        assert grant.all_nodes is True

    def test_can_command_from_permission(self):
        """节点命令权限隐含可下发命令。"""
        grant = _build_node_scope({}, ["node.command"])
        assert grant.can_command is True

    def test_explicit_nodes_and_groups(self):
        """显式声明的节点与组原样保留。"""
        manifest = {"node_scope": {"nodes": ["uuid-1", "uuid-2"], "groups": ["group-a"]}}
        grant = _build_node_scope(manifest, [])
        assert grant.nodes == ("uuid-1", "uuid-2")
        assert grant.groups == ("group-a",)

    def test_wildcard_permission_implies_all(self):
        """'*' 权限隐含全节点与可下发命令。"""
        grant = _build_node_scope({}, ["*"])
        assert grant.all_nodes is True
        assert grant.can_command is True

    def test_node_wildcard_implies_all(self):
        """节点通配权限隐含全节点与可下发命令。"""
        grant = _build_node_scope({}, ["node.*"])
        assert grant.all_nodes is True
        assert grant.can_command is True


class TestBuildStorageQuota:
    """验证 manifest storage → StorageQuotaConfig 转换。"""

    def test_full_quota(self):
        """完整声明的存储配额逐项落到配置对象。"""
        manifest = {
            "storage": {
                "bucket_quota_bytes": 1073741824,
                "max_object_bytes": 52428800,
                "allowed_content_types": ["application/json", "text/csv"],
                "retention_days": 90,
            },
        }
        quota = _build_storage_quota(manifest)
        assert quota is not None
        assert quota.bucket_quota_bytes == 1073741824
        assert quota.max_object_bytes == 52428800
        assert quota.allowed_content_types == ("application/json", "text/csv")
        assert quota.retention_days == 90

    def test_no_storage_returns_none(self):
        """无存储声明时返回 None。"""
        assert _build_storage_quota({}) is None
        assert _build_storage_quota({"storage": None}) is None

    def test_full_valid_quota(self):
        """合法的最小配额声明正常构建。"""
        manifest = {
            "storage": {
                "bucket_quota_bytes": 1024,
                "max_object_bytes": 512,
                "allowed_content_types": ["application/json"],
                "retention_days": 30,
            },
        }
        quota = _build_storage_quota(manifest)
        assert quota.bucket_quota_bytes == 1024
        assert quota.max_object_bytes == 512
        assert quota.allowed_content_types == ("application/json",)
        assert quota.retention_days == 30

    def test_zero_bucket_quota_raises(self):
        """bucket_quota_bytes 为 0 时 StorageQuotaConfig 拒绝构建。"""
        manifest = {"storage": {"bucket_quota_bytes": 0, "max_object_bytes": 512, "allowed_content_types": ["*"]}}
        with pytest.raises(ValueError, match="bucket_quota_bytes"):
            _build_storage_quota(manifest)

    def test_empty_content_types_raises(self):
        """allowed_content_types 为空时 StorageQuotaConfig 拒绝构建。"""
        manifest = {"storage": {"bucket_quota_bytes": 1024, "max_object_bytes": 512}}
        with pytest.raises(ValueError, match="allowed_content_types"):
            _build_storage_quota(manifest)


class TestSelectRuntimeProfile:
    """验证 select_runtime_profile 根据权限和 manifest 选择正确的运行时配置。"""

    def test_trusted_builtin_plugin(self):
        """内置可信插件选中 TRUSTED_BUILTIN 档位。"""
        profile = select_runtime_profile("2fa-totp", {}, [])
        assert profile.name == TRUSTED_BUILTIN

    def test_container_isolated_for_sandbox_disable(self):
        """声明关闭沙箱时选中容器隔离档位。"""
        profile = select_runtime_profile("my-plugin", {}, ["sandbox.disable"])
        assert profile.name == CONTAINER_ISOLATED

    def test_worker_isolated_for_network_access(self):
        """需要出网时选中 worker 隔离档位。"""
        profile = select_runtime_profile("my-plugin", {}, ["network.access"])
        assert profile.name == WORKER_ISOLATED

    def test_worker_isolated_for_database_write(self):
        """需要写数据库时选中 worker 隔离档位。"""
        profile = select_runtime_profile("my-plugin", {}, ["database.write"])
        assert profile.name == WORKER_ISOLATED

    def test_in_process_restricted_for_api_routes(self):
        """仅声明 API 路由时选中受限进程内档位。"""
        profile = select_runtime_profile("my-plugin", {"api_routes": [{"path": "test"}]}, ["api.route"])
        assert profile.name == IN_PROCESS_RESTRICTED

    def test_in_process_restricted_for_events(self):
        """仅声明事件订阅时选中受限进程内档位。"""
        profile = select_runtime_profile("my-plugin", {"events": [{"name": "test:event"}]}, ["event.subscribe"])
        assert profile.name == IN_PROCESS_RESTRICTED

    def test_manifest_only_minimal(self):
        """仅前端声明时选中 MANIFEST_ONLY 档位。"""
        profile = select_runtime_profile("my-plugin", {"frontend": [{"type": "widget", "name": "w"}]}, ["frontend.widget"])
        assert profile.name == MANIFEST_ONLY

    def test_worker_takes_precedence_over_in_process(self):
        """同时声明高风险权限和后端处理器时，应选 worker 隔离。"""
        profile = select_runtime_profile(
            "my-plugin",
            {"api_routes": [{"path": "test"}]},
            ["network.access", "api.route"],
        )
        assert profile.name == WORKER_ISOLATED


class TestBuildRuntimeCapabilitySet:
    """验证 build_runtime_capability_set 整体构建。"""

    def test_empty_manifest_produces_defaults(self):
        """空清单构建出全关闭的默认能力集。"""
        cs = build_runtime_capability_set("test-plugin", {}, [])
        assert cs.plugin_id == "test-plugin"
        assert cs.permissions == frozenset()
        assert cs.file_paths == ()
        assert cs.network_egress == ()
        assert cs.plugin_calls == ()
        assert cs.node_scope == NodeScopeGrant()
        assert cs.storage_quota is None

    def test_permissions_are_stripped_and_frozen(self):
        """权限条目去除空白与空值后冻结为集合。"""
        cs = build_runtime_capability_set("p", {}, ["  cache.read  ", "", "database.write"])
        assert cs.permissions == frozenset({"cache.read", "database.write"})

    def test_plugin_id_from_manifest_fallback(self):
        """未传插件 id 时回落到清单声明的 id。"""
        cs = build_runtime_capability_set("", {"id": "from-manifest"}, [])
        assert cs.plugin_id == "from-manifest"

    def test_full_manifest_all_grants_populated(self):
        """完整清单下各类授权都被正确填充。"""
        manifest = {
            "id": "full-plugin",
            "network": {"egress": [{"name": "api", "hosts": ["api.example.com"]}]},
            "node_scope": {"nodes": ["uuid-1"], "all_nodes": False},
            "storage": {
                "bucket_quota_bytes": 1073741824,
                "max_object_bytes": 52428800,
                "allowed_content_types": ["application/json"],
                "retention_days": 90,
            },
        }
        permissions = [
            "database.read", "database.write", "network.access",
            "node.info", "cache.read", "cache.write",
            "plugin.storage.read", "plugin.storage.write",
            "plugin.api:other.method",
            "file.path:/tmp/test",
        ]
        cs = build_runtime_capability_set("full-plugin", manifest, permissions)

        assert len(cs.network_egress) == 1
        assert len(cs.plugin_calls) == 1
        assert cs.storage_quota is not None
        assert len(cs.file_paths) == 1
        assert cs.node_scope.nodes == ("uuid-1",)

    def test_v2_manifest_keeps_non_data_capability_declarations(self):
        """API v2 清单仍保留非数据类能力声明，未审批权限不生效。"""
        manifest = {
            "api_version": 2,
            "id": "v2-plugin",
            "network": {
                "egress": [
                    {
                        "name": "declared_api",
                        "hosts": ["api.example.com"],
                    },
                ],
            },
            "storage": {
                "bucket_quota_bytes": 1024,
                "max_object_bytes": 512,
                "allowed_content_types": ["application/json"],
                "retention_days": 1,
            },
        }

        approved = build_runtime_capability_set(
            "v2-plugin",
            manifest,
            ["network.access", "plugin.storage.read"],
            approved_capability_ids=(),
        )
        unapproved = build_runtime_capability_set(
            "v2-plugin",
            manifest,
            ["plugin.storage.read"],
            approved_capability_ids=(),
        )

        assert approved.get_network_egress("declared_api") is not None
        assert approved.has_permission("network.access") is True
        assert approved.storage_quota is not None
        assert unapproved.get_network_egress("declared_api") is not None
        assert unapproved.has_permission("network.access") is False


class TestHasPermission:
    """验证 RuntimeCapabilitySet.has_permission() 匹配逻辑。"""

    def _make_cs(self, permissions):
        """按给定权限列表构建能力集。"""
        return build_runtime_capability_set("test", {}, permissions)

    def test_exact_match(self):
        """完全相同的权限名匹配成功。"""
        cs = self._make_cs(["cache.read"])
        assert cs.has_permission("cache.read") is True

    def test_no_match(self):
        """未声明的权限匹配失败。"""
        cs = self._make_cs(["cache.read"])
        assert cs.has_permission("cache.write") is False

    def test_wildcard_matches_all(self):
        """'*' 权限匹配任意权限检查。"""
        cs = self._make_cs(["*"])
        assert cs.has_permission("database.write") is True
        assert cs.has_permission("sandbox.disable") is True

    def test_prefix_wildcard(self):
        """前缀通配只匹配同前缀的权限。"""
        cs = self._make_cs(["node.*"])
        assert cs.has_permission("node.info") is True
        assert cs.has_permission("node.command") is True
        assert cs.has_permission("cache.read") is False

    def test_path_permission_match(self):
        """路径权限按其子树匹配，其他路径不匹配。"""
        cs = self._make_cs(["file.path:/data"])
        assert cs.has_permission("file.path:/data/child") is True
        assert cs.has_permission("file.path:/other") is False

    def test_scoped_plugin_api_match(self):
        """作用域跨插件权限只匹配同一目标插件。"""
        cs = self._make_cs(["plugin.api:target.*"])
        assert cs.has_permission("plugin.api:target.method") is True
        assert cs.has_permission("plugin.api:other.method") is False

    def test_empty_permission_returns_false(self):
        """空字符串与 None 一律不匹配。"""
        cs = self._make_cs(["cache.read"])
        assert cs.has_permission("") is False
        assert cs.has_permission(None) is False


class TestRequirePermission:
    """验证 RuntimeCapabilitySet.require_permission() 抛异常行为。"""

    def test_raises_on_missing(self):
        """缺少权限时抛 PermissionError。"""
        cs = build_runtime_capability_set("test", {}, ["cache.read"])
        with pytest.raises(PermissionError, match="缺少权限"):
            cs.require_permission("cache.write")

    def test_no_raise_on_present(self):
        """权限存在时不抛异常。"""
        cs = build_runtime_capability_set("test", {}, ["cache.read"])
        cs.require_permission("cache.read")


class TestAllowsFilePath:
    """验证 RuntimeCapabilitySet.allows_file_path() 路径匹配。"""

    def test_file_path_permission_grants_access(self):
        """realpath 解析后路径匹配。macOS 上 /tmp → /private/tmp 等。"""
        declared_path = os.path.realpath("/tmp/data")
        cs = build_runtime_capability_set("test", {}, [f"file.path:{declared_path}"])
        assert cs.allows_file_path(os.path.join(declared_path, "file.txt")) is True

    def test_file_path_generic_grants_all(self):
        """通用 file.path 权限（无具体路径）放行任意路径。"""
        cs = build_runtime_capability_set("test", {}, ["file.path"])
        assert cs.allows_file_path("/any/path") is True

    def test_no_file_path_permission_denies(self):
        """无文件权限时拒绝任意路径。"""
        cs = build_runtime_capability_set("test", {}, ["cache.read"])
        assert cs.allows_file_path("/tmp/data/file.txt") is False


class TestGetNetworkEgress:
    """验证 RuntimeCapabilitySet.get_network_egress() 按名称查找。"""

    def test_find_by_name(self):
        """按名称命中已声明的出口授权。"""
        manifest = {"network": {"egress": [{"name": "api", "hosts": ["api.example.com"]}]}}
        cs = build_runtime_capability_set("test", manifest, ["network.access"])
        grant = cs.get_network_egress("api")
        assert grant is not None
        assert grant.hosts == ("api.example.com",)

    def test_not_found_returns_none(self):
        """未声明的出口名称返回 None。"""
        cs = build_runtime_capability_set("test", {}, [])
        assert cs.get_network_egress("nonexistent") is None


class TestToSummary:
    """验证 RuntimeCapabilitySet.to_summary() 输出完整性。"""

    def test_summary_contains_all_keys(self):
        """摘要包含权限、出口、调用与运行时档位等全部键。"""
        cs = build_runtime_capability_set(
            "test",
            {
                "network": {"egress": [{"name": "e", "hosts": ["h"]}]},
            },
            ["database.read", "plugin.api:t.m"],
        )
        summary = cs.to_summary()
        assert summary["plugin_id"] == "test"
        assert "database.read" in summary["permissions"]
        assert "e" in summary["network_egress"]
        assert "plugin.api:t.m" in summary["plugin_calls"]
        assert "runtime_profile" in summary
        assert "runtime_profile_reason" in summary


class TestFrozenGrants:
    """验证所有 grant dataclass 实例不可变。"""

    @pytest.mark.parametrize("grant_factory", [
        lambda: FilePathGrant(path="/tmp"),
        lambda: NetworkEgressGrant(name="e", hosts=("h",)),
        lambda: PluginCallGrant(capability="plugin.api", target_plugin_id="t"),
        lambda: NodeScopeGrant(),
    ])
    def test_grant_is_frozen(self, grant_factory):
        """各类 grant 实例不可变，赋值抛 FrozenInstanceError。"""
        grant = grant_factory()
        field_name = list(grant.__dataclass_fields__.keys())[0]
        with pytest.raises(FrozenInstanceError):
            setattr(grant, field_name, "modified")

    def test_runtime_capability_set_is_frozen(self):
        """能力集实例本身不可变。"""
        cs = build_runtime_capability_set("test", {}, ["cache.read"])
        with pytest.raises(FrozenInstanceError):
            cs.plugin_id = "hacked"
