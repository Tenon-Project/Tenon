"""面向 SDK 插件作者的独立 manifest 与源码校验器。"""

from __future__ import annotations

import ast
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

import yaml


KNOWN_MANIFEST_FIELDS = frozenset({
    "id",
    "name",
    "version",
    "author",
    "description",
    "icon",
    "i18n",
    "manifest_version",
    "api_version",
    "sdk_version",
    "host_version",
    "package_format",
    "capabilities",
    "build",
    "lifecycle",
    "llm_connector",
    "llm_connectors",
    "contracts",
    "test",
    "permissions",
    "permission_requirements",
    "agreements",
    "usage",
    "usage_guide",
    "dependencies",
    "boundary_tokens",
    "node_bundle",
    "disable_sandbox",
    "events",
    "node_actions",
    "frontend",
    "config_entry",
    "api_routes",
    "plugin_apis",
    "plugin_hooks",
    "docs",
    "settings",
    "permission_items",
    "permissions_defined",
    "audit_actions",
    "database_models",
    "database_access",
    "system_services",
    "cache_namespaces",
    "guard",
    "cluster_actions",
    "dashboard_modules",
    "network",
    "node_scope",
    "cache_keys",
    "runtime",
    "sandbox",
    "auto_enable",
    "install",
    "host_slots",
    "websocket_routes",
    "scheduler_jobs",
    "telemetry_access",
    "telemetry_write",
    "storage",
    "provides_runner_kinds",
    "bootstrap_auth_adapter",
    "security_matrix",
    "test_placement",
    "test_fixture",
    "test_dependencies",
    "management_commands",
    "permission_presets",
})

KNOWN_PLUGIN_PERMISSIONS = frozenset({
    "event.subscribe",
    "event.publish",
    "event.define",
    "plugin.api",
    "plugin.hook",
    "plugin.guard.kind",
    "plugin.guard.scope",
    "plugin.guard.reviewer_source",
    "plugin.guard.assessor",
    "plugin.guard.backend",
    "plugin.guard.events",
    "plugin.invocation.delegate",
    "node.action",
    "node.action.critical",
    "api.route",
    "api.route.signed_webhook",
    "api.read",
    "api.write",
    "frontend.component",
    "frontend.page",
    "frontend.widget",
    "frontend.dashboard",
    "database.read",
    "database.write",
    "cache.read",
    "cache.write",
    "auth.token",
    "auth.two_factor",
    "user.lookup",
    "user.provision",
    "container.image.read",
    "runtime.read",
    "runtime.lease.read",
    "runtime.control",
    "runtime.release.verify",
    "runtime.image.admit",
    "runtime.volume.migrate",
    "runtime.volume.delete",
    "runtime.ticket.issue",
    "llm.relay.ticket",
    "runtime.event.consume",
    "scm.provider.register",
    "scm.provider.use",
    "worker.enqueue",
    "worker.handler",
    "plugin.scheduler.register",
    "plugin.scheduler.manage",
    "plugin.telemetry.read",
    "plugin.telemetry.write",
    "plugin.probe.execute",
    "plugin.source.archive.create",
    "plugin.source.edit.commit",
    "plugin.source.add.commit",
    "plugin.authenticated_http.request",
    "plugin.s3.inventory.read",
    "plugin.external_archive.lease.issue",
    "plugin.external_archive.import",
    "plugin.secret.delegate",
    "plugin.secret.delegation.accept",
    "plugin.local_service.manage",
    "plugin.gpu_process.enable",
    "plugin.gpu_process.read",
    "realtime.send",
    "plugin.realtime.publish",
    "setting.define",
    "setting.read",
    "setting.write",
    "permission.define",
    "audit.define",
    "audit.write",
    "file.read",
    "file.write",
    "file.path",
    "plugin.storage.read",
    "plugin.storage.write",
    "plugin.storage.delete",
    "plugin.preference.read",
    "plugin.preference.write",
    "plugin.debug",
    "plugin.artifact.upload",
    "help.search",
    "node.info",
    "node.command",
    "node.service_proxy",
    "node.manage",
    "group.read",
    "group.manage",
    "command.read",
    "command.execute",
    "command.execute_node",
    "file.distribute",
    "network.access",
    "package.install",
    "package.manage",
    "package.import",
    "sandbox.disable",
    "cluster.action.execute",
    "cluster.action.critical",
    "notification.send",
    "webhook.deliver",
    "plugin.secret.read",
    "plugin.secret.write",
    "message.send",
    "smtp.send",
    "playbook.read",
    "playbook.edit",
    "playbook.run",
    "drift.read",
    "drift.write",
    "federation.read",
    "federation.execute",
    "cluster.task.read",
    "screen.hook",
    "screen.transform_data",
    "screen.inject_panel",
    "screen.inject_stat",
    "ws.route",
    "runtime.async",
})

INTERNAL_IMPORT_ROOTS = frozenset({"apps", "util", "django", "middleware", "consumers"})
DIRECT_NETWORK_IMPORTS = frozenset({"requests", "socket", "urllib.request", "urllib3", "http.client", "aiohttp", "websocket"})
DANGEROUS_IMPORTS = frozenset({"subprocess", "ctypes", "pickle", "multiprocessing", "marshal"})
REMOVED_SDK_IMPORTS = frozenset({"pluginsdk"})
API_V2_LEGACY_DATA_CALLS = frozenset({
    "db_model", "db_query", "db_create", "db_update", "db_delete",
    "db_table", "db_quote_table", "db_quote_column", "db_table_exists", "db_column_names",
    "db_query_sql", "db_query_one_sql",
    "db_execute_sql", "db_execute_schema", "db_create_table", "db_create_index",
    "db_insert", "db_update_table", "db_delete_from", "get_database",
    "cache_get", "cache_set", "cache_add", "cache_delete",
})
API_V2_LEGACY_DATA_CONTEXT_ATTRIBUTES = frozenset({"database", "models"})
API_V2_LEGACY_DATA_IMPORT = "src.plugin_sdk.database"
PLUGIN_ID_RE = re.compile(r"^[A-Za-z0-9_-]+$")
CALLABLE_RE = re.compile(r"^[A-Za-z0-9_.-]+$")
HTTP_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})
LIFECYCLE_PHASES = frozenset({
    "pre_install",
    "post_install",
    "pre_upgrade",
    "post_upgrade",
    "pre_disable",
    "post_disable",
    "pre_uninstall",
})


@dataclass(frozen=True)
class ManifestIssue:
    """单条校验问题：错误码、消息、严重级别与定位信息。"""

    code: str
    message: str
    severity: str = "error"
    path: str = ""
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        """转为可序列化字典；空路径与空行号省略。"""
        result = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.path:
            result["path"] = self.path
        if self.line is not None:
            result["line"] = self.line
        return result


@dataclass(frozen=True)
class ManifestReport:
    """一次校验的汇总报告：插件标识、目录、清单路径与问题列表。"""

    plugin_id: str
    plugin_dir: str
    manifest_path: str
    issues: tuple[ManifestIssue, ...] = field(default_factory=tuple)

    @property
    def valid(self) -> bool:
        """是否存在 error 级别问题；仅含 warning 时仍视为有效。"""
        return not any(issue.severity == "error" for issue in self.issues)

    def to_dict(self) -> dict[str, Any]:
        """转为可序列化字典，含有效性与全部问题明细。"""
        return {
            "plugin_id": self.plugin_id,
            "plugin_dir": self.plugin_dir,
            "manifest_path": self.manifest_path,
            "valid": self.valid,
            "issues": [issue.to_dict() for issue in self.issues],
        }


def load_manifest(manifest_path: str | os.PathLike[str]) -> dict[str, Any]:
    """读取并解析 ``plugin.yaml``。

    Args:
        manifest_path: 清单文件路径。

    Returns:
        清单顶层对象。

    Raises:
        ValueError: 顶层不是对象时抛出。
        OSError: 文件无法读取时抛出。
        yaml.YAMLError: YAML 解析失败时抛出。
    """
    with open(manifest_path, "r", encoding="utf-8") as fh:
        manifest = yaml.safe_load(fh) or {}
    if not isinstance(manifest, dict):
        raise ValueError("plugin.yaml 顶层必须是对象")
    return manifest


def permission_names(manifest: dict[str, Any]) -> list[str]:
    """提取清单声明的全部权限码（含 ``permission_requirements``）。

    Args:
        manifest: 已解析的清单对象。

    Returns:
        去空后的权限码列表。
    """
    names: list[str] = []
    for item in manifest.get("permissions") or []:
        if isinstance(item, str):
            names.append(item.strip())
        elif isinstance(item, dict):
            names.append(str(item.get("permission") or item.get("name") or "").strip())
    for item in manifest.get("permission_requirements") or []:
        if isinstance(item, str):
            names.append(item.strip())
        elif isinstance(item, dict):
            names.append(str(item.get("permission") or item.get("name") or "").strip())
    return [name for name in names if name]


def _localized_text_has_value(value: Any) -> bool:
    """判断本地化文本（字符串/映射/标量）是否含有非空内容。"""
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return any(str(item or "").strip() for item in value.values())
    return value is not None and bool(str(value).strip())


def _manifest_has_permission(permissions: Iterable[str], permission: str) -> bool:
    """判断权限集合是否覆盖目标权限（含 ``*`` 与 ``前缀.*`` 通配）。"""
    permission_set = set(permissions or [])
    if "*" in permission_set or permission in permission_set:
        return True
    return any(item.endswith(".*") and permission.startswith(item[:-1]) for item in permission_set)


def _is_known_permission(permission: str) -> bool:
    """判断权限码是否为已知插件权限（含通配与参数化形式）。"""
    if permission == "*":
        return True
    if permission.startswith("file.path:"):
        return True
    if ":" in permission and permission.split(":", 1)[0] in {"plugin.api", "plugin.hook"}:
        return True
    if permission.endswith(".*"):
        return permission[:-2] in {item.rsplit(".", 1)[0] for item in KNOWN_PLUGIN_PERMISSIONS}
    return permission in KNOWN_PLUGIN_PERMISSIONS


def _relative(path: Path, base: Path) -> str:
    """返回相对 ``base`` 的路径字符串；不在其内时返回原路径。"""
    try:
        return str(path.relative_to(base))
    except ValueError:
        return str(path)


def _validate_permission_entries(manifest: dict[str, Any], manifest_path: str) -> list[ManifestIssue]:
    """校验 ``permissions`` 声明：格式、重复、未知权限与 purpose/effect。"""
    issues: list[ManifestIssue] = []
    seen: set[str] = set()
    for item in manifest.get("permissions") or []:
        if isinstance(item, str):
            permission = item.strip()
            issues.append(ManifestIssue(
                "legacy_permission_format",
                f"权限 {permission} 应使用对象格式并声明 purpose/effect",
                "error",
                manifest_path,
            ))
            purpose = effect = ""
        elif isinstance(item, dict):
            permission = str(item.get("permission") or item.get("name") or "").strip()
            purpose = item.get("purpose")
            effect = item.get("effect")
        else:
            issues.append(ManifestIssue("invalid_permission_item", f"无效权限声明: {item}", "error", manifest_path))
            continue

        if not permission:
            issues.append(ManifestIssue("permission_missing_name", "权限声明缺少 permission", "error", manifest_path))
            continue
        if permission in seen:
            issues.append(ManifestIssue("duplicate_permission", f"重复权限声明: {permission}", "warning", manifest_path))
        seen.add(permission)
        if not _is_known_permission(permission):
            issues.append(ManifestIssue("unknown_permission", f"未知插件权限: {permission}", "error", manifest_path))
        if not _localized_text_has_value(purpose) or not _localized_text_has_value(effect):
            issues.append(ManifestIssue(
                "permission_missing_purpose_effect",
                f"权限 {permission} 缺少 purpose/effect",
                "error",
                manifest_path,
            ))
        if permission.startswith("file.path:") and not os.path.isabs(permission[len("file.path:"):].strip()):
            issues.append(ManifestIssue(
                "file_path_permission_not_absolute",
                f"路径权限必须使用绝对路径: {permission}",
                "error",
                manifest_path,
            ))
    return issues


def _validate_handler_definition(
    issues: list[ManifestIssue],
    item: Any,
    section: str,
    manifest_path: str,
    *,
    requires_handler: bool = True,
):
    """校验单个声明项为对象且 ``handler`` 字段合法，问题追加到 ``issues``。"""
    if not isinstance(item, dict):
        issues.append(ManifestIssue("invalid_manifest_item", f"{section} 项必须是对象: {item}", "error", manifest_path))
        return
    handler = str(item.get("handler") or "").strip()
    if requires_handler and not handler:
        issues.append(ManifestIssue("handler_missing", f"{section} 缺少 handler", "error", manifest_path))
    if handler and not CALLABLE_RE.match(handler):
        issues.append(ManifestIssue("handler_invalid", f"{section} handler 非法: {handler}", "error", manifest_path))


def _validate_manifest_shape(manifest: dict[str, Any], plugin_dir: Path, manifest_path: str) -> list[ManifestIssue]:
    """校验清单整体形态：必填字段、版本约束、各声明段与权限配套关系。"""
    issues: list[ManifestIssue] = []
    plugin_id = str(manifest.get("id") or "").strip()
    permissions = permission_names(manifest)
    api_version = manifest.get("api_version")

    for key in sorted(set(manifest) - KNOWN_MANIFEST_FIELDS):
        issues.append(ManifestIssue("manifest_unknown_field", f"未知 manifest 字段: {key}", "warning", manifest_path))

    test_placement = manifest.get('test_placement')
    if test_placement is not None and test_placement != 'plugin_only':
        issues.append(ManifestIssue(
            'test_placement_invalid',
            'test_placement 仅支持 plugin_only',
            'error',
            manifest_path,
        ))
    test_fixture = manifest.get('test_fixture')
    if test_fixture is not None and not isinstance(test_fixture, bool):
        issues.append(ManifestIssue(
            'test_fixture_invalid',
            'test_fixture 必须是布尔值',
            'error',
            manifest_path,
        ))
    if test_fixture is True and test_placement != 'plugin_only':
        issues.append(ManifestIssue(
            'test_fixture_placement_missing',
            'test_fixture=true 时必须声明 test_placement: plugin_only',
            'error',
            manifest_path,
        ))

    test_dependencies = manifest.get('test_dependencies')
    if test_dependencies is not None:
        if test_placement != 'plugin_only':
            issues.append(ManifestIssue(
                'test_dependencies_placement_missing',
                'test_dependencies 仅能与 test_placement: plugin_only 一起声明',
                'error',
                manifest_path,
            ))
        if not isinstance(test_dependencies, list):
            issues.append(ManifestIssue(
                'test_dependencies_invalid',
                'test_dependencies 必须是列表',
                'error',
                manifest_path,
            ))
        else:
            for item in test_dependencies:
                if not isinstance(item, dict) or not str(item.get('id') or '').strip():
                    issues.append(ManifestIssue(
                        'test_dependency_invalid',
                        'test_dependencies 每项必须包含 id',
                        'error',
                        manifest_path,
                    ))

    for key in ("id", "name", "version"):
        if not str(manifest.get(key) or "").strip():
            issues.append(ManifestIssue("manifest_required_field_missing", f"plugin.yaml 缺少必填字段: {key}", "error", manifest_path))
    if plugin_id and not PLUGIN_ID_RE.match(plugin_id):
        issues.append(ManifestIssue("plugin_id_invalid", f"无效插件 ID: {plugin_id}", "error", manifest_path))

    if api_version == 2:
        if str(manifest.get("sdk_version") or "").strip() not in {"^3.0", "^4.0"}:
            issues.append(ManifestIssue(
                "api_v2_sdk_version_invalid",
                "api_version: 2 必须声明 sdk_version: ^4.0（过渡期接受 ^3.0）",
                "error",
                manifest_path,
            ))
        for legacy_field in ("database_access", "cache_keys"):
            if legacy_field in manifest:
                issues.append(ManifestIssue(
                    "api_v2_legacy_data_surface", f"api_version: 2 禁止声明 {legacy_field}", "error", manifest_path,
                ))

    try:
        package_format = int(manifest.get("package_format") or 1)
    except (TypeError, ValueError):
        package_format = 1
        issues.append(ManifestIssue("package_format_invalid", "package_format 必须是整数", "error", manifest_path))
    if package_format >= 2:
        if not str(manifest.get("sdk_version") or "").strip():
            issues.append(ManifestIssue("sdk_version_missing", "package_format 2 应声明 sdk_version", "warning", manifest_path))
        if not str(manifest.get("host_version") or "").strip():
            issues.append(ManifestIssue("host_version_missing", "package_format 2 应声明 host_version", "warning", manifest_path))
        if not isinstance(manifest.get("capabilities"), (dict, list)):
            issues.append(ManifestIssue("capabilities_missing", "package_format 2 应声明 capabilities 兼容矩阵", "warning", manifest_path))

    lifecycle = manifest.get("lifecycle") or {}
    if lifecycle:
        if not isinstance(lifecycle, dict):
            issues.append(ManifestIssue("lifecycle_invalid", "lifecycle 必须是对象", "error", manifest_path))
        else:
            for phase, handler in lifecycle.items():
                phase_name = str(phase or "").strip()
                if phase_name not in LIFECYCLE_PHASES:
                    issues.append(ManifestIssue("lifecycle_phase_invalid", f"未知生命周期阶段: {phase_name}", "error", manifest_path))
                if handler and not CALLABLE_RE.match(str(handler)):
                    issues.append(ManifestIssue("lifecycle_handler_invalid", f"生命周期 handler 非法: {handler}", "error", manifest_path))

    issues.extend(_validate_permission_entries(manifest, manifest_path))

    if manifest.get("disable_sandbox") and not _manifest_has_permission(permissions, "sandbox.disable"):
        issues.append(ManifestIssue("sandbox_disable_permission_missing", "disable_sandbox=true 时必须声明 sandbox.disable", "error", manifest_path))
    if "*" in permissions:
        issues.append(ManifestIssue("wildcard_permission", "第三方插件不应声明 '*' 泛化权限", "error", manifest_path))

    events = manifest.get("events") or []
    if events and not _manifest_has_permission(permissions, "event.subscribe"):
        issues.append(ManifestIssue("event_permission_missing", "声明 events 时必须声明 event.subscribe", "error", manifest_path))
    for event in events:
        if isinstance(event, str):
            event_name = event.strip()
        elif isinstance(event, dict):
            event_name = str(event.get("name") or "").strip()
            _validate_handler_definition(issues, event, "events", manifest_path)
        else:
            issues.append(ManifestIssue("event_invalid", f"无效事件定义: {event}", "error", manifest_path))
            continue
        if not event_name or (":" not in event_name and "." not in event_name):
            issues.append(ManifestIssue("event_name_invalid", f"事件名应为 namespace:name 或 namespace.name: {event_name}", "error", manifest_path))

    node_actions = manifest.get("node_actions") or []
    if node_actions and not _manifest_has_permission(permissions, "node.action"):
        issues.append(ManifestIssue("node_action_permission_missing", "声明 node_actions 时必须声明 node.action", "error", manifest_path))
    for action in node_actions:
        # panel_to_node 是发往插件节点 bundle 的声明式协议，不会由 Panel
        # backend 回调处理；只有 node_to_panel（以及缺失方向的保守情形）才
        # 必须提供 Panel handler。这样工具链不会把真实 Node 动作误判为缺失。
        requires_handler = not (
            isinstance(action, dict)
            and str(action.get("direction") or "").strip() == "panel_to_node"
        )
        _validate_handler_definition(
            issues,
            action,
            "node_actions",
            manifest_path,
            requires_handler=requires_handler,
        )
        if isinstance(action, dict) and action.get("needs_signature") and not _manifest_has_permission(permissions, "node.action.critical"):
            issues.append(ManifestIssue("critical_node_action_permission_missing", "needs_signature=true 时必须声明 node.action.critical", "error", manifest_path))

    api_routes = manifest.get("api_routes") or []
    if api_routes and not _manifest_has_permission(permissions, "api.route"):
        issues.append(ManifestIssue("api_route_permission_missing", "声明 api_routes 时必须声明 api.route", "error", manifest_path))
    for route in api_routes:
        _validate_handler_definition(issues, route, "api_routes", manifest_path)
        if not isinstance(route, dict):
            continue
        path = str(route.get("path") or "").strip()
        if not path:
            issues.append(ManifestIssue("api_route_path_missing", "api_routes 缺少 path", "error", manifest_path))
        if os.path.isabs(path) or ".." in path.split("/"):
            issues.append(ManifestIssue("api_route_path_invalid", f"API path 不能为绝对路径或包含 ..: {path}", "error", manifest_path))
        methods = route.get("methods") or ["GET"]
        if isinstance(methods, str):
            methods = [methods]
        if not isinstance(methods, list) or not methods:
            issues.append(ManifestIssue("api_route_methods_invalid", f"API route {path} methods 必须是非空列表", "error", manifest_path))
        else:
            for method in methods:
                if str(method or "").upper() not in HTTP_METHODS:
                    issues.append(ManifestIssue("api_route_method_unknown", f"未知 HTTP 方法: {method}", "error", manifest_path))
        authentication = str(route.get("authentication") or "user").strip()
        if authentication not in {"user", "signed_webhook"}:
            issues.append(ManifestIssue("api_route_authentication_invalid", f"API route {path} authentication 非法: {authentication}", "error", manifest_path))
        if authentication == "signed_webhook":
            if "api.route.signed_webhook" not in permissions:
                issues.append(ManifestIssue("api_route_signed_webhook_permission_missing", f"API route {path} 必须显式声明 api.route.signed_webhook", "error", manifest_path))
            normalized_methods = [str(method or "").upper() for method in methods] if isinstance(methods, list) else []
            if normalized_methods != ["POST"]:
                issues.append(ManifestIssue("api_route_signed_webhook_method_invalid", f"强签名 Webhook 路由 {path} 仅允许 POST", "error", manifest_path))
            if str(route.get("required_permission") or "").strip():
                issues.append(ManifestIssue("api_route_signed_webhook_user_permission_invalid", f"强签名 Webhook 路由 {path} 不得声明 required_permission", "error", manifest_path))
            max_body_bytes = route.get("max_body_bytes")
            if not isinstance(max_body_bytes, int) or isinstance(max_body_bytes, bool) or not 0 < max_body_bytes <= 10 * 1024 * 1024:
                issues.append(ManifestIssue("api_route_signed_webhook_body_limit_invalid", f"强签名 Webhook 路由 {path} 必须声明 1..10485760 的 max_body_bytes", "error", manifest_path))
            verifier = route.get("webhook_verifier")
            if not callable(verifier) and not str(verifier or "").strip():
                issues.append(ManifestIssue("api_route_signed_webhook_verifier_missing", f"强签名 Webhook 路由 {path} 必须声明 webhook_verifier", "error", manifest_path))
        elif not str(route.get("required_permission") or "").strip():
            issues.append(ManifestIssue("api_route_permission_implicit", f"API 路由 {path or '<unknown>'} 应显式声明 required_permission", "warning", manifest_path))

    for section, permission in (("plugin_apis", "plugin.api"), ("plugin_hooks", "plugin.hook")):
        items = manifest.get(section) or []
        if items and not _manifest_has_permission(permissions, permission):
            issues.append(ManifestIssue(f"{section}_permission_missing", f"声明 {section} 时必须声明 {permission}", "error", manifest_path))
        for item in items:
            _validate_handler_definition(issues, item, section, manifest_path)
            if isinstance(item, dict):
                name = str(item.get("name") or "").strip()
                if not name or not CALLABLE_RE.match(name):
                    issues.append(ManifestIssue(f"{section}_name_invalid", f"{section} name 非法: {name}", "error", manifest_path))

    management_commands = manifest.get('management_commands') or []
    if not isinstance(management_commands, list):
        issues.append(ManifestIssue(
            'management_commands_invalid',
            'management_commands 必须是列表',
            'error',
            manifest_path,
        ))
    else:
        command_names: set[str] = set()
        for item in management_commands:
            if not isinstance(item, dict):
                issues.append(ManifestIssue(
                    'management_command_invalid',
                    f'management_commands 项必须是对象: {item}',
                    'error',
                    manifest_path,
                ))
                continue
            unknown_fields = set(item) - {'name', 'module', 'description'}
            if unknown_fields:
                issues.append(ManifestIssue(
                    'management_command_unknown_fields',
                    f'management_commands 包含未知字段: {sorted(unknown_fields)}',
                    'error',
                    manifest_path,
                ))
            name = str(item.get('name') or '').strip()
            if not re.fullmatch(r'[a-z][a-z0-9_]{0,79}', name):
                issues.append(ManifestIssue(
                    'management_command_name_invalid',
                    f'无效的插件管理命令名称: {name}',
                    'error',
                    manifest_path,
                ))
                continue
            if name in command_names:
                issues.append(ManifestIssue(
                    'management_command_duplicate',
                    f'重复的插件管理命令名称: {name}',
                    'error',
                    manifest_path,
                ))
            command_names.add(name)
            expected_module = f'backend.management.commands.{name}'
            module = str(item.get('module') or '').strip()
            if module != expected_module:
                issues.append(ManifestIssue(
                    'management_command_module_invalid',
                    f'插件管理命令 {name} module 必须为 {expected_module}',
                    'error',
                    manifest_path,
                ))
            command_file = plugin_dir / f'{expected_module.replace(".", "/")}.py'
            if not command_file.is_file():
                issues.append(ManifestIssue(
                    'management_command_file_missing',
                    f'插件管理命令文件不存在: {command_file.relative_to(plugin_dir)}',
                    'error',
                    manifest_path,
                ))
            description = item.get('description')
            if not isinstance(description, dict):
                issues.append(ManifestIssue(
                    'management_command_description_invalid',
                    f'插件管理命令 {name} 必须声明双语 description',
                    'error',
                    manifest_path,
                ))
            elif not str(description.get('zh-CN') or '').strip() or not str(
                description.get('en-US') or description.get('en') or ''
            ).strip():
                issues.append(ManifestIssue(
                    'management_command_description_incomplete',
                    f'插件管理命令 {name} description 必须包含 zh-CN 和 en-US',
                    'error',
                    manifest_path,
                ))

    frontend_raw = manifest.get("frontend") or []
    frontend_root = "frontend"
    frontend_items: list[Any] = []
    if isinstance(frontend_raw, dict):
        frontend_root = str(frontend_raw.get("root") or "frontend").strip() or "frontend"
        if os.path.isabs(frontend_root) or ".." in Path(frontend_root).parts:
            issues.append(ManifestIssue("frontend_root_invalid", f"frontend.root 不能为绝对路径或包含 ..: {frontend_root}", "error", manifest_path))
        entries = frontend_raw.get("entries") or frontend_raw.get("components") or frontend_raw.get("pages") or []
        if isinstance(entries, dict):
            frontend_items = list(entries.values())
        elif isinstance(entries, list):
            frontend_items = entries
        elif entries:
            issues.append(ManifestIssue("frontend_entries_invalid", "frontend.entries/components/pages 必须是列表或对象", "error", manifest_path))
    elif isinstance(frontend_raw, list):
        frontend_items = frontend_raw
    elif frontend_raw:
        issues.append(ManifestIssue("frontend_invalid", "frontend 必须是列表或对象", "error", manifest_path))

    for item in frontend_items:
        if not isinstance(item, dict):
            issues.append(ManifestIssue("frontend_item_invalid", f"frontend 项必须是对象: {item}", "error", manifest_path))
            continue
        comp_type = str(item.get("type") or "widget").strip()
        required = {
            "page": "frontend.page",
            "dashboard": "frontend.dashboard",
            "widget": "frontend.widget",
            "menu_item": "frontend.page",
        }.get(comp_type, "frontend.component")
        if not _manifest_has_permission(permissions, required):
            issues.append(ManifestIssue("frontend_permission_missing", f"前端组件 {item.get('name') or ''} 需要 {required}", "error", manifest_path))
        entry = str(item.get("entry") or "").strip()
        if entry:
            entry_path = plugin_dir / frontend_root / entry
            if not entry_path.is_file():
                issues.append(ManifestIssue("frontend_entry_missing", f"前端入口不存在: {frontend_root}/{entry}", "warning", manifest_path))

    config_entry = manifest.get("config_entry")
    if config_entry:
        if not _manifest_has_permission(permissions, "frontend.component"):
            issues.append(ManifestIssue("config_entry_permission_missing", "声明 config_entry 时必须声明 frontend.component", "error", manifest_path))
        if isinstance(config_entry, dict):
            entry = str(config_entry.get("entry") or "").strip()
            if entry and not (plugin_dir / "frontend" / entry).is_file():
                issues.append(ManifestIssue("config_entry_file_missing", f"配置入口不存在: frontend/{entry}", "warning", manifest_path))
        else:
            issues.append(ManifestIssue("config_entry_invalid", "config_entry 必须是对象", "error", manifest_path))

    if manifest.get("settings") and not _manifest_has_permission(permissions, "setting.define"):
        issues.append(ManifestIssue("setting_define_permission_missing", "声明 settings 时必须声明 setting.define", "error", manifest_path))
    if (manifest.get("permission_items") or manifest.get("permissions_defined")) and not _manifest_has_permission(permissions, "permission.define"):
        issues.append(ManifestIssue("permission_define_permission_missing", "声明 permission_items 时必须声明 permission.define", "error", manifest_path))
    if manifest.get("audit_actions") and not _manifest_has_permission(permissions, "audit.define"):
        issues.append(ManifestIssue("audit_define_permission_missing", "声明 audit_actions 时必须声明 audit.define", "error", manifest_path))

    network = manifest.get("network") or {}
    if network:
        if not any(_manifest_has_permission(permissions, code) for code in ("network.access", "plugin.source.archive.create")):
            issues.append(ManifestIssue("network_access_permission_missing", "声明 network 时必须声明对应网络能力权限", "error", manifest_path))
        egress_items = network.get("egress") if isinstance(network, dict) else None
        if not isinstance(egress_items, list) or not egress_items:
            issues.append(ManifestIssue("network_egress_missing", "network.egress 必须是非空列表", "warning", manifest_path))
        else:
            for item in egress_items:
                if not isinstance(item, dict):
                    continue
                ports = item.get("ports") or []
                if isinstance(ports, int):
                    ports = [ports]
                if ports and (
                    not isinstance(ports, list)
                    or any(
                        isinstance(port, bool)
                        or not isinstance(port, int)
                        or not 0 < port <= 65535
                        for port in ports
                    )
                ):
                    issues.append(ManifestIssue(
                        "network_ports_invalid",
                        "network.egress.ports 必须是 1..65535 的整数列表",
                        "error",
                        manifest_path,
                    ))
                if not isinstance(item.get("allow_private_network", False), bool):
                    issues.append(ManifestIssue(
                        "network_allow_private_network_invalid",
                        "network.egress.allow_private_network 必须是布尔值",
                        "error",
                        manifest_path,
                    ))

    return issues


def _iter_backend_files(plugin_dir: Path) -> Iterable[Path]:
    """遍历插件 ``backend/`` 目录下的全部 Python 文件（排序后返回）。"""
    backend_dir = plugin_dir / "backend"
    if not backend_dir.is_dir():
        return []
    return sorted(path for path in backend_dir.rglob("*.py") if path.is_file())


def _module_matches(module_name: str, blocked: str) -> bool:
    """判断模块名是否等于被禁模块或以其为父包。"""
    return module_name == blocked or module_name.startswith(f"{blocked}.")


def _module_root(module_name: str) -> str:
    """返回模块名的顶层包名。"""
    return str(module_name or "").split(".", 1)[0]


def _attribute_chain(node: ast.AST) -> tuple[str, ...]:
    """把属性访问链（如 ``a.b.c``）展开为名称元组。"""
    parts: list[str] = []
    current = node
    while isinstance(current, ast.Attribute):
        parts.append(current.attr)
        current = current.value
    if isinstance(current, ast.Name):
        parts.append(current.id)
    parts.reverse()
    return tuple(parts)


def _call_uses_event_subscription_api(func: ast.AST) -> bool:
    """判断调用表达式是否使用事件订阅 API（``ctx.events.subscribe`` 等）。"""
    if isinstance(func, ast.Attribute):
        chain = _attribute_chain(func)
        if len(chain) >= 2 and chain[-2:] in {("events", "subscribe"), ("events", "subscribe_once")}:
            return True
        if func.attr in {"event", "subscribe_event"} and isinstance(func.value, ast.Name) and func.value.id in {"plugin", "self"}:
            return True
    return False


def _append_import_issue(
    issues: list[ManifestIssue],
    module_name: str,
    relpath: str,
    line: int,
    *,
    api_v2: bool,
):
    """按导入策略检查模块名，命中违规时追加问题（SDK 自身导入豁免）。"""
    if not module_name:
        return
    if api_v2 and _module_matches(module_name, API_V2_LEGACY_DATA_IMPORT):
        issues.append(ManifestIssue(
            "api_v2_legacy_data_import",
            "api_version: 2 必须使用 ctx.data，禁止导入 src.plugin_sdk.database",
            "error",
            relpath,
            line,
        ))
        return
    if (
        module_name in {"src.plugin_sdk"}
        or module_name.startswith(("src.plugin_sdk.",))
    ):
        return
    if (
        relpath.startswith("backend/management/commands/")
        and module_name == "django.core.management.base"
    ):
        return
    if (
        module_name in {"src.apps.plugin.base", "apps.plugin.base"}
        or module_name.startswith(("src.apps.plugin.base.", "apps.plugin.base."))
    ):
        issues.append(ManifestIssue("legacy_base_plugin_import", "新插件应使用 src.plugin_sdk，不直接导入 src.apps.plugin.base", "error", relpath, line))
        return
    if any(_module_matches(module_name, blocked) for blocked in DANGEROUS_IMPORTS):
        issues.append(ManifestIssue("dangerous_import", f"禁止导入高危模块: {module_name}", "error", relpath, line))
        return
    if any(_module_matches(module_name, blocked) for blocked in DIRECT_NETWORK_IMPORTS):
        issues.append(ManifestIssue("direct_network_import", f"网络访问必须通过 SDK ctx.network，禁止直接导入: {module_name}", "error", relpath, line))
        return
    if _module_root(module_name) in INTERNAL_IMPORT_ROOTS:
        issues.append(ManifestIssue("internal_host_import", f"插件不能直接导入宿主内部模块: {module_name}", "error", relpath, line))
        return
    if any(_module_matches(module_name, blocked) for blocked in REMOVED_SDK_IMPORTS):
        issues.append(ManifestIssue("removed_sdk_import", f"旧 pluginsdk 已移除，插件只能使用 src.plugin_sdk: {module_name}", "error", relpath, line))


def _is_sdk_context_value(node: ast.AST) -> bool:
    """判断表达式节点是否代表 SDK 上下文（``ctx``/``context``/``get_context()``）。"""
    if isinstance(node, ast.Name):
        return node.id in {"ctx", "context"}
    if isinstance(node, ast.Attribute):
        return node.attr == "context" and isinstance(node.value, ast.Name) and node.value.id in {"self", "plugin"}
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            return node.func.id == "get_context"
        if isinstance(node.func, ast.Attribute):
            return node.func.attr == "get_context"
    return False


def _validate_backend_file(
    plugin_dir: Path,
    filepath: Path,
    *,
    manifest_permissions: Iterable[str] = (),
    api_v2: bool,
) -> list[ManifestIssue]:
    """静态校验单个后端源码文件：导入策略、动态导入、旧数据接口与导出约定。"""
    relpath = _relative(filepath, plugin_dir)
    try:
        source = filepath.read_text(encoding="utf-8")
    except UnicodeDecodeError:
        return [ManifestIssue("source_decode_error", "Python 文件必须使用 UTF-8 编码", "error", relpath)]
    try:
        tree = ast.parse(source, filename=relpath)
    except SyntaxError as exc:
        return [ManifestIssue("source_syntax_error", f"语法错误: {exc}", "error", relpath, exc.lineno)]

    issues: list[ManifestIssue] = []
    has_sdk_plugin_export = False
    uses_event_subscription_api = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _append_import_issue(issues, alias.name, relpath, node.lineno, api_v2=api_v2)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                _append_import_issue(issues, node.module, relpath, node.lineno, api_v2=api_v2)
        elif isinstance(node, ast.Call):
            func = node.func
            if _call_uses_event_subscription_api(func):
                uses_event_subscription_api = True
            if api_v2 and isinstance(func, ast.Attribute) and func.attr in API_V2_LEGACY_DATA_CALLS:
                issues.append(ManifestIssue(
                    "api_v2_legacy_data_call",
                    f"api_version: 2 禁止调用旧数据接口: {func.attr}()",
                    "error",
                    relpath,
                    node.lineno,
                ))
            if isinstance(func, ast.Name) and func.id == "__import__":
                issues.append(ManifestIssue("dynamic_import", "禁止使用 __import__ 动态导入", "error", relpath, node.lineno))
            elif isinstance(func, ast.Attribute) and func.attr == "import_module":
                if isinstance(func.value, ast.Name) and func.value.id == "importlib":
                    issues.append(ManifestIssue("dynamic_import", "禁止使用 importlib.import_module 动态导入", "error", relpath, node.lineno))
        elif (
            api_v2
            and isinstance(node, ast.Attribute)
            and node.attr in API_V2_LEGACY_DATA_CONTEXT_ATTRIBUTES
            and _is_sdk_context_value(node.value)
        ):
            issues.append(ManifestIssue(
                "api_v2_legacy_data_context",
                f"api_version: 2 禁止访问 ctx.{node.attr}，必须使用 ctx.data",
                "error",
                relpath,
                node.lineno,
            ))
        elif isinstance(node, ast.Assign):
            target_names = [target.id for target in node.targets if isinstance(target, ast.Name)]
            if "plugin" in target_names:
                has_sdk_plugin_export = True

    if filepath.name == "__init__.py" and filepath.parent.name == "backend" and not has_sdk_plugin_export:
        issues.append(ManifestIssue("sdk_plugin_export_missing", "backend/__init__.py 应导出 plugin = Plugin('<id>') 或 plugin = MyPlugin()", "warning", relpath))
    if uses_event_subscription_api and not _manifest_has_permission(manifest_permissions, "event.subscribe"):
        issues.append(ManifestIssue("event_permission_missing", "使用 plugin.event、self.event 或 ctx.events.subscribe/subscribe_once 时必须声明 event.subscribe", "error", relpath))
    return issues


def validate_manifest_file(manifest_path: str | os.PathLike[str], *, check_source: bool = True) -> ManifestReport:
    """校验单个 ``plugin.yaml`` 及其 backend 源码，返回汇总报告。

    Args:
        manifest_path: 清单文件路径。
        check_source: 是否同时扫描 backend 源码合规性。

    Returns:
        校验报告；清单解析失败时报告含解析错误。
    """
    manifest_file = Path(manifest_path).resolve()
    plugin_dir = manifest_file.parent
    issues: list[ManifestIssue] = []
    try:
        manifest = load_manifest(manifest_file)
    except Exception as exc:
        report_plugin_id = plugin_dir.name
        return ManifestReport(
            plugin_id=report_plugin_id,
            plugin_dir=str(plugin_dir),
            manifest_path=str(manifest_file),
            issues=(ManifestIssue("manifest_parse_error", f"清单解析失败: {exc}", "error", str(manifest_file)),),
        )

    plugin_id = str(manifest.get("id") or plugin_dir.name).strip()
    issues.extend(_validate_manifest_shape(manifest, plugin_dir, str(manifest_file)))

    backend_dir = plugin_dir / "backend"
    if not backend_dir.is_dir():
        issues.append(ManifestIssue("backend_missing", "缺少 backend/ 目录", "error", str(backend_dir)))
    elif not (backend_dir / "__init__.py").is_file():
        issues.append(ManifestIssue("backend_init_missing", "缺少 backend/__init__.py", "error", str(backend_dir / "__init__.py")))

    if check_source and backend_dir.is_dir():
        manifest_permissions = permission_names(manifest)
        api_v2 = manifest.get("api_version") == 2
        for filepath in _iter_backend_files(plugin_dir):
            issues.extend(_validate_backend_file(
                plugin_dir,
                filepath,
                manifest_permissions=manifest_permissions,
                api_v2=api_v2,
            ))

    return ManifestReport(
        plugin_id=plugin_id,
        plugin_dir=str(plugin_dir),
        manifest_path=str(manifest_file),
        issues=tuple(issues),
    )


def validate_plugin_directory(plugin_dir: str | os.PathLike[str], *, check_source: bool = True) -> ManifestReport:
    """校验插件目录下的 ``plugin.yaml`` 与源码。

    Args:
        plugin_dir: 插件根目录。
        check_source: 是否同时扫描 backend 源码合规性。

    Returns:
        校验报告。
    """
    plugin_path = Path(plugin_dir).resolve()
    return validate_manifest_file(plugin_path / "plugin.yaml", check_source=check_source)
