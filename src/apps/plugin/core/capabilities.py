"""插件运行时能力集：由 manifest 与权限构建插件可使用的授权集合。"""

from __future__ import annotations

import os
from dataclasses import dataclass, replace
from typing import Iterable

from src.apps.plugin.permissions import is_scoped_plugin_permission, permission_matches, scoped_plugin_permission_matches
from src.apps.plugin.core.data_contracts import CacheNamespaceGrant, PluginModelGrant
from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
from src.apps.plugin.core.runtime_profiles import RuntimeProfile, select_runtime_profile
from src.apps.plugin.ports.storage import StorageQuotaConfig


@dataclass(frozen=True)
class FilePathGrant:
    """文件路径授权：插件可访问的宿主文件路径及读写权限。"""

    path: str
    read: bool = True
    write: bool = True


@dataclass(frozen=True)
class NetworkEgressGrant:
    """网络出站授权：限制插件可访问的协议、主机、端口与 HTTP 方法。"""

    name: str
    schemes: tuple[str, ...] = ("http", "https")
    hosts: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    methods: tuple[str, ...] = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS")
    timeout_seconds: float = 30.0
    max_response_bytes: int = 10 * 1024 * 1024
    allow_private_network: bool = True
    trusted_endpoint: bool = True
    purpose: str = ""
    url: str = ""


@dataclass(frozen=True)
class PluginCallGrant:
    """插件间调用授权：声明可调用的能力、目标插件与目标函数。"""

    capability: str
    target_plugin_id: str
    callable_name: str = "*"


@dataclass(frozen=True)
class NodeScopeGrant:
    """节点作用域授权：限定插件可操作的节点、分组与命令能力。"""

    nodes: tuple[str, ...] = ()
    groups: tuple[str, ...] = ()
    all_nodes: bool = False
    can_command: bool = False


@dataclass(frozen=True)
class RuntimeCapabilitySet:
    """插件运行时能力集：权限、文件、网络、插件调用、节点作用域与存储配额的聚合。"""

    plugin_id: str
    permissions: frozenset[str]
    file_paths: tuple[FilePathGrant, ...] = ()
    network_egress: tuple[NetworkEgressGrant, ...] = ()
    plugin_calls: tuple[PluginCallGrant, ...] = ()
    node_scope: NodeScopeGrant = NodeScopeGrant()
    system_operations: tuple = ()
    plugin_models: tuple[PluginModelGrant, ...] = ()
    cache_namespaces: tuple[CacheNamespaceGrant, ...] = ()
    storage_quota: StorageQuotaConfig | None = None
    runtime_profile: RuntimeProfile = RuntimeProfile("manifest_only")

    def has_permission(self, permission: str) -> bool:
        """判断能力集是否包含指定权限；scoped 权限按通配符匹配。"""
        permission = str(permission or "").strip()
        if not permission:
            return False
        if is_scoped_plugin_permission(permission):
            return any(scoped_plugin_permission_matches(item, permission) for item in self.permissions)
        if "*" in self.permissions:
            return True
        return permission_matches(self.permissions, permission)

    def require_permission(self, permission: str) -> None:
        """校验插件持有指定权限，缺失时拒绝执行。

        Raises:
            PermissionError: 插件缺少该权限。
        """
        if not self.has_permission(permission):
            raise PermissionError(f"插件 {self.plugin_id} 缺少权限: {permission}")

    def allows_file_path(self, filepath: str) -> bool:
        """判断是否允许访问指定文件路径（含 file.path 全局授权或路径级授权）。"""
        if self.has_permission("file.path"):
            return True
        requested = f"file.path:{os.path.realpath(filepath)}"
        return self.has_permission(requested)

    def get_network_egress(self, name: str) -> NetworkEgressGrant | None:
        """按名称查找网络出站授权，未声明时返回 None。"""
        name = str(name or "").strip()
        for grant in self.network_egress:
            if grant.name == name:
                return grant
        return None

    def to_summary(self) -> dict:
        """返回能力集的摘要字典，供审计与调试展示。"""
        return {
            "plugin_id": self.plugin_id,
            "permissions": sorted(self.permissions),
            "runtime_profile": self.runtime_profile.name,
            "runtime_profile_reason": self.runtime_profile.reason,
            "file_paths": [grant.path for grant in self.file_paths],
            "network_egress": [grant.name for grant in self.network_egress],
            "plugin_calls": [
                f"{grant.capability}:{grant.target_plugin_id}.{grant.callable_name}"
                for grant in self.plugin_calls
            ],
            "system_operations": [grant.approval_id for grant in self.system_operations],
            "plugin_models": [grant.name for grant in self.plugin_models],
            "cache_namespaces": [grant.name for grant in self.cache_namespaces],
        }


def _as_tuple(value, default=()) -> tuple:
    """把标量、可迭代或空值统一规范化为元组。"""
    if value in (None, ""):
        return tuple(default)
    if isinstance(value, str):
        return (value,)
    return tuple(value or default)


def _normalize_methods(methods) -> tuple[str, ...]:
    """规范化 HTTP 方法列表为大写去空形式，缺省为常见方法全集。"""
    values = _as_tuple(methods, ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"))
    return tuple(str(item or "").strip().upper() for item in values if str(item or "").strip())


def _normalize_schemes(schemes) -> tuple[str, ...]:
    """规范化 URL 协议列表为小写去空形式，缺省为 http/https。"""
    values = _as_tuple(schemes, ("http", "https"))
    return tuple(str(item or "").strip().lower() for item in values if str(item or "").strip())


def _normalize_ports(ports) -> tuple[int, ...]:
    """规范化端口列表为 1..65535 的整数元组。

    Raises:
        ValueError: 存在布尔、非整数或越界的端口。
    """
    values = _as_tuple(ports)
    normalized: list[int] = []
    for item in values:
        if isinstance(item, bool) or not isinstance(item, int) or not 0 < item <= 65535:
            raise ValueError("network.egress.ports 必须是 1..65535 的整数列表")
        normalized.append(item)
    return tuple(normalized)


def _build_file_path_grants(permissions: Iterable[str]) -> tuple[FilePathGrant, ...]:
    """从 ``file.path:<路径>`` 权限中提取文件路径授权列表。"""
    grants = []
    for permission in permissions or []:
        permission = str(permission or "").strip()
        if not permission.startswith("file.path:"):
            continue
        path = os.path.realpath(permission[len("file.path:"):].strip())
        if path:
            grants.append(FilePathGrant(path=path))
    return tuple(grants)


def _build_network_egress_grants(manifest: dict) -> tuple[NetworkEgressGrant, ...]:
    """从 manifest 的 network.egress 声明构建网络出站授权列表。"""
    grants = []
    egress_items = ((manifest.get("network") or {}).get("egress") or [])
    for item in egress_items:
        if not isinstance(item, dict):
            continue
        name = str(item.get("name") or "").strip()
        if not name:
            continue
        grants.append(NetworkEgressGrant(
            name=name,
            schemes=_normalize_schemes(item.get("schemes")),
            hosts=tuple(str(host or "").strip().lower() for host in _as_tuple(item.get("hosts")) if str(host or "").strip()),
            ports=_normalize_ports(item.get("ports")),
            methods=_normalize_methods(item.get("methods")),
            timeout_seconds=float(item.get("timeout_seconds") or item.get("timeout") or 30),
            max_response_bytes=int(item.get("max_response_bytes") or 10 * 1024 * 1024),
            allow_private_network=bool(item.get("allow_private_network", True)),
            trusted_endpoint=bool(item.get("trusted_endpoint", True)),
            purpose=str(item.get("purpose") or "").strip(),
            url=str(item.get("url") or item.get("base_url") or "").strip(),
        ))
    return tuple(grants)


def _build_plugin_call_grants(permissions: Iterable[str]) -> tuple[PluginCallGrant, ...]:
    """从 scoped 插件调用权限中提取插件间调用授权列表。"""
    grants = []
    for permission in permissions or []:
        permission = str(permission or "").strip()
        if not is_scoped_plugin_permission(permission):
            continue
        capability, scope = permission.split(":", 1)
        target, _, callable_name = scope.partition(".")
        grants.append(PluginCallGrant(
            capability=capability,
            target_plugin_id=target,
            callable_name=callable_name or "*",
        ))
    return tuple(grants)


def _build_node_scope(manifest: dict, permissions: Iterable[str]) -> NodeScopeGrant:
    """由 manifest 的 node_scope 声明与节点权限构建节点作用域授权。"""
    scope = manifest.get("node_scope") or {}
    permission_set = frozenset(permissions or [])
    return NodeScopeGrant(
        nodes=tuple(str(item or "").strip() for item in scope.get("nodes") or [] if str(item or "").strip()),
        groups=tuple(str(item or "").strip() for item in scope.get("groups") or [] if str(item or "").strip()),
        all_nodes=bool(scope.get("all_nodes") or "node.info" in permission_set or "node.*" in permission_set or "*" in permission_set),
        can_command=bool("node.command" in permission_set or "node.*" in permission_set or "*" in permission_set),
    )


def _build_storage_quota(manifest: dict) -> StorageQuotaConfig | None:
    """从 manifest 的 storage 声明构建存储配额配置，未声明时返回 None。"""
    storage = manifest.get("storage")
    if storage is None:
        return None
    if not isinstance(storage, dict):
        raise ValueError("插件 storage 必须是对象")
    return StorageQuotaConfig(
        bucket_quota_bytes=StorageQuotaConfig.parse_bucket_quota(storage),
        max_object_bytes=int(storage.get("max_object_bytes") or 0),
        allowed_content_types=tuple(str(item or "").strip() for item in storage.get("allowed_content_types") or () if str(item or "").strip()),
        retention_days=int(storage.get("retention_days") or 0),
    )


def build_runtime_capability_set(
    plugin_id: str,
    manifest: dict,
    permissions: Iterable[str],
    approved_capability_ids: Iterable[str] = (),
) -> RuntimeCapabilitySet:
    """由插件 ID、manifest、权限与已审批能力构建运行时能力集。

    api_version 为 2 时按数据契约裁剪系统操作、插件模型与缓存命名空间，
    仅保留已审批通过的能力项。

    Args:
        plugin_id: 插件 ID，缺省回退 manifest 的 id 字段。
        manifest: 插件 manifest 字典。
        permissions: 插件持有的权限集合。
        approved_capability_ids: 已审批通过的能力标识集合。

    Returns:
        聚合后的运行时能力集。
    """
    manifest = dict(manifest or {})
    plugin_id = str(plugin_id or manifest.get("id") or "").strip()
    permission_set = frozenset(str(item or "").strip() for item in permissions or [] if str(item or "").strip())
    runtime_profile = select_runtime_profile(plugin_id, manifest, permission_set)
    if manifest.get("api_version") == 2:
        contract = normalize_api_v2_data_contract(manifest)
        approved = frozenset(
            str(item or "").strip()
            for item in approved_capability_ids or ()
            if str(item or "").strip()
        )
        system_operations = tuple(
            grant for grant in contract.system_operations if grant.approval_id in approved
        )
        plugin_models = tuple(
            replace(model, operations=frozenset(operation for operation in model.operations if f"data:{model.name}:{operation}" in approved),
                    named_queries=tuple(query for query in model.named_queries
                        if query.restricted_count is None or query.restricted_approval_id(model.name) in approved))
            for model in contract.plugin_models
        )
        plugin_models = tuple(model for model in plugin_models if model.operations or any(
            query.restricted_count is not None for query in model.named_queries))
        cache_namespaces = tuple(
            replace(namespace, operations=frozenset(operation for operation in namespace.operations if f"cache:{namespace.name}:{operation}" in approved))
            for namespace in contract.cache_namespaces
        )
        cache_namespaces = tuple(namespace for namespace in cache_namespaces if namespace.operations)
        return RuntimeCapabilitySet(
            plugin_id=plugin_id,
            permissions=permission_set,
            file_paths=_build_file_path_grants(permission_set),
            network_egress=_build_network_egress_grants(manifest),
            plugin_calls=_build_plugin_call_grants(permission_set),
            node_scope=_build_node_scope(manifest, permission_set),
            system_operations=system_operations,
            plugin_models=plugin_models,
            cache_namespaces=cache_namespaces,
            storage_quota=_build_storage_quota(manifest),
            runtime_profile=runtime_profile,
        )
    return RuntimeCapabilitySet(
        plugin_id=plugin_id,
        permissions=permission_set,
        file_paths=_build_file_path_grants(permission_set),
        network_egress=_build_network_egress_grants(manifest),
        plugin_calls=_build_plugin_call_grants(permission_set),
        node_scope=_build_node_scope(manifest, permission_set),
        storage_quota=_build_storage_quota(manifest),
        runtime_profile=runtime_profile,
    )
