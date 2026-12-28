"""严格沙箱静态检查：校验插件清单与后端源码是否满足零信任边界。

在插件加载 / 发布前对 ``plugin.yaml`` 与 ``backend/`` 源码做静态扫描，
拦截高危导入、动态代码、跨插件后端访问与清单越权声明。
"""
from __future__ import annotations

import ast
import os
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Iterable

import yaml

from src.apps.plugin.permissions import get_manifest_permission_names, get_missing_permission_requirement_declarations
from src.apps.plugin.core.runtime_profiles import trusted_builtin_plugin_ids


STRICT_MANIFEST_FIELDS = frozenset({
    "id",
    "name",
    "version",
    "author",
    "description",
    "group",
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
    "contracts",
    "test",
    "permissions",
    "permission_requirements",
    "agreements",
    "usage",
    "usage_guide",
    "dependencies",
    "disable_sandbox",
    "events",
    "message_categories",
    "notice_presentation",
    "node_actions",
    "node_bundle",
    "frontend",
    "config_entry",
    "api_routes",
    "plugin_apis",
    "plugin_hooks",
    "settings",
    "permission_items",
    "permissions_defined",
    "audit_actions",
    "database_models",
    "database_access",
    "system_services",
    "cluster_actions",
    "dashboard_modules",
    "network",
    "node_scope",
    "cache_keys",
    "cache_namespaces",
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
    "provides_driver_kinds",
    "bootstrap_auth_adapter",
    "security_matrix",
    "test_placement",
    "test_dependencies",
})

INTERNAL_IMPORT_ROOTS = frozenset({"apps", "util", "django", "middleware", "consumers", "Tenon"})


@lru_cache(maxsize=1)
def _known_plugin_directory_ids() -> frozenset[str]:
    """发现两个插件根下全部插件磁盘目录名（用于区分组目录与插件目录）。

    内置根支持 ``根/<plugin-id>`` 与 ``根/<group>/<plugin-id>`` 两种布局，
    判定 ``src.plugins.*`` 形态的跨插件导入时需要已知插件目录名集合来
    区分组目录与插件目录。Django 未配置或发现失败时返回空集合，检查
    退化为保守判定（不会抛异常）。
    """
    from src.apps.plugin.core.loader import PluginLoader

    try:
        from django.conf import settings

        root_names = (settings.BUILTIN_PLUGINS_DIR, settings.PLUGINS_DIR)
    except Exception:
        return frozenset()
    loader = PluginLoader()
    ids: set[str] = set()
    for root_name in root_names:
        for plugin_dir in loader.discover_plugin_dirs(str(root_name)):
            ids.add(os.path.basename(plugin_dir))
    return frozenset(ids)


def _src_plugins_module_owner_index(parts: list[str]) -> int:
    """解析 ``src.plugins.*`` 形态模块名中插件 id 所在下标；无法解析返回 -1。

    ``src.plugins.<plugin-id>.xxx`` 时插件 id 在下标 2；
    ``src.plugins.<group>.<plugin-id>.xxx`` 时插件 id 在下标 3。
    """
    if len(parts) < 3:
        return -1
    known_ids = _known_plugin_directory_ids()
    if parts[2] in known_ids:
        return 2
    if len(parts) >= 4:
        return 3
    return 2


def _is_internal_host_import(module_name: str) -> bool:
    """判断模块名是否指向宿主内部包（含 ``src.<内部包>`` 形态）。"""
    parts = module_name.split(".")
    if parts[0] in INTERNAL_IMPORT_ROOTS:
        return True
    return len(parts) >= 2 and parts[0] == "src" and parts[1] in INTERNAL_IMPORT_ROOTS
DIRECT_NETWORK_IMPORTS = frozenset({"requests", "socket", "urllib.request", "urllib3", "http.client", "aiohttp", "websocket"})
DANGEROUS_IMPORTS = frozenset({"subprocess", "ctypes", "pickle", "shelve", "multiprocessing", "marshal", "cffi"})
LEGACY_SDK_IMPORTS = frozenset({"pluginsdk"})
API_V2_LEGACY_DATA_CALLS = frozenset({
    'db_model', 'db_query', 'db_create', 'db_update', 'db_delete',
    'db_table', 'db_quote_table', 'db_quote_column', 'db_table_exists', 'db_column_names',
    'db_query_sql', 'db_query_one_sql',
    'db_execute_sql', 'db_execute_schema', 'db_create_table', 'db_create_index',
    'db_insert', 'db_update_table', 'db_delete_from', 'get_database',
    'cache_get', 'cache_set', 'cache_add', 'cache_delete',
})
API_V2_LEGACY_DATA_CONTEXT_ATTRIBUTES = frozenset({'database', 'models'})
API_V2_LEGACY_DATA_IMPORT = 'src.plugin_sdk.database'

# 与 sandbox.py:BLOCKED_OS_FUNCTIONS 保持同步 — 运行时守卫拦截的 os 函数，
# strict_sandbox 静态扫描也必须检测
BLOCKED_OS_RUNTIME_FUNCTIONS = frozenset({
    'system', 'popen', 'execv', 'execve', 'spawnv', 'spawnve',
    'fork', 'forkpty', 'wait', 'waitpid', 'wait3', 'wait4',
    'kill', 'killpg', 'nice', 'setuid', 'setgid', 'setreuid',
    'setregid', 'setsid', 'setpgid', 'setpgrp',
    # 进程环境对插件不可见：运行期守卫已拦，静态扫描必须同步。
    'getenv', 'putenv', 'unsetenv',
})

# 运行时守卫拦截的内置函数调用 — sandbox.py:runtime_guard() 会 patch builtins.eval/breakpoint 等
DANGEROUS_BUILTIN_CALLS = frozenset({"eval", "exec", "compile", "breakpoint", "__import__"})


@dataclass(frozen=True)
class StrictSandboxIssue:
    """单条严格沙箱检查结果。

    Attributes:
        code: 机器可读的问题码。
        message: 人类可读的问题描述。
        path: 相对插件目录的文件路径。
        severity: 严重级别（``error`` / ``warning``）。
        line: 源码行号（可选）。
    """

    code: str
    message: str
    path: str = ""
    severity: str = "error"
    line: int | None = None

    def to_dict(self) -> dict:
        """转换为可序列化字典，省略空路径与无行号字段。"""
        data = {
            "code": self.code,
            "message": self.message,
            "severity": self.severity,
        }
        if self.path:
            data["path"] = self.path
        if self.line is not None:
            data["line"] = self.line
        return data


@dataclass(frozen=True)
class StrictSandboxReport:
    """单个插件的严格沙箱检查报告。

    Attributes:
        plugin_id: 插件标识。
        plugin_dir: 插件目录。
        issues: 检查发现的问题元组。
    """

    plugin_id: str
    plugin_dir: str
    issues: tuple[StrictSandboxIssue, ...] = field(default_factory=tuple)

    @property
    def valid(self) -> bool:
        """不存在 error 级问题时返回 ``True``。"""
        return not any(issue.severity == "error" for issue in self.issues)

    def to_dict(self) -> dict:
        """转换为可序列化字典。"""
        return {
            "plugin_id": self.plugin_id,
            "plugin_dir": self.plugin_dir,
            "valid": self.valid,
            "issues": [issue.to_dict() for issue in self.issues],
        }


def _read_manifest(plugin_dir: str) -> tuple[dict, list[StrictSandboxIssue]]:
    """读取并解析插件清单。

    Returns:
        ``(清单字典, 问题列表)``；缺失或解析失败时清单为空字典。
    """
    manifest_path = os.path.join(plugin_dir, "plugin.yaml")
    if not os.path.isfile(manifest_path):
        return {}, [StrictSandboxIssue("manifest_missing", "缺少 plugin.yaml", manifest_path)]
    try:
        with open(manifest_path, "r", encoding="utf-8") as fh:
            manifest = yaml.safe_load(fh) or {}
    except Exception as exc:
        return {}, [StrictSandboxIssue("manifest_parse_error", f"清单解析失败: {exc}", manifest_path)]
    if not isinstance(manifest, dict):
        return {}, [StrictSandboxIssue("manifest_invalid", "plugin.yaml 顶层必须是对象", manifest_path)]
    return manifest, []


def _relative(path: str, base: str) -> str:
    """返回相对 ``base`` 的路径；无法计算时原样返回。"""
    try:
        return os.path.relpath(path, base)
    except ValueError:
        return path


def _module_root(module_name: str) -> str:
    """返回模块名的顶层包名。"""
    return str(module_name or "").split(".", 1)[0]


def _matches_module(module_name: str, blocked: str) -> bool:
    """判断模块名是否为被禁模块本身或其子模块。"""
    return module_name == blocked or module_name.startswith(f"{blocked}.")


def _is_direct_network_import(module_name: str) -> bool:
    """判断模块名是否命中直连网络模块清单。"""
    return any(_matches_module(module_name, blocked) for blocked in DIRECT_NETWORK_IMPORTS)


def _is_dangerous_import(module_name: str) -> bool:
    """判断模块名是否命中高危模块清单。"""
    return any(_matches_module(module_name, blocked) for blocked in DANGEROUS_IMPORTS)


def _is_other_plugin_import(plugin_id: str, module_name: str) -> bool:
    """判断模块导入是否指向其他插件后端。

    同时接受 ``plugins.<plugin-id>.xxx`` 虚拟包形态与内置插件物理路径形态
    ``src.plugins.<plugin-id>.xxx`` / ``src.plugins.<group>.<plugin-id>.xxx``。
    """
    parts = str(module_name or "").split(".")
    if len(parts) >= 2 and parts[0] == "plugins" and parts[1] != plugin_id:
        return True
    if len(parts) >= 3 and parts[0] == "src" and parts[1] == "plugins":
        owner_index = _src_plugins_module_owner_index(parts)
        return owner_index > 0 and parts[owner_index] != plugin_id
    return False


def _is_legacy_sdk_import(module_name: str) -> bool:
    """判断模块名是否命中已移除的旧版 SDK 清单。"""
    return any(_matches_module(module_name, blocked) for blocked in LEGACY_SDK_IMPORTS)


def _append_import_issue(
    issues: list[StrictSandboxIssue],
    plugin_id: str,
    module_name: str,
    path: str,
    line: int,
    *,
    api_v2: bool,
):
    """按优先级检查单个导入模块并追加对应问题。"""
    if not module_name:
        return
    if api_v2 and _matches_module(module_name, API_V2_LEGACY_DATA_IMPORT):
        issues.append(StrictSandboxIssue(
            'api_v2_legacy_data_import',
            'api_version: 2 必须使用 ctx.data，禁止导入 src.plugin_sdk.database',
            path,
            'error',
            line,
        ))
        return
    if (
        module_name in {"src.apps.plugin.base", "apps.plugin.base"}
        or module_name.startswith(("src.apps.plugin.base.", "apps.plugin.base."))
    ):
        issues.append(StrictSandboxIssue(
            "legacy_base_plugin_import",
            "严格沙箱下第三方插件不能直接导入 apps.plugin.base/BasePlugin",
            path,
            "warning" if plugin_id in trusted_builtin_plugin_ids() else "error",
            line,
        ))
        return
    if _is_dangerous_import(module_name):
        issues.append(StrictSandboxIssue("dangerous_import", f"禁止导入高危模块: {module_name}", path, "error", line))
        return
    if _is_direct_network_import(module_name):
        issues.append(StrictSandboxIssue(
            "direct_network_import",
            f"网络访问必须通过宿主 NetworkPort，禁止直接导入: {module_name}",
            path,
            "error",
            line,
        ))
        return
    if _is_other_plugin_import(plugin_id, module_name):
        issues.append(StrictSandboxIssue(
            "cross_plugin_backend_import",
            f"禁止直接导入其他插件后端模块: {module_name}",
            path,
            "error",
            line,
        ))
        return
    if _is_internal_host_import(module_name):
        issues.append(StrictSandboxIssue(
            "internal_host_import",
            f"严格沙箱下第三方插件不能直接导入宿主内部模块: {module_name}",
            path,
            "warning" if plugin_id in trusted_builtin_plugin_ids() else "error",
            line,
        ))
        return
    if _is_legacy_sdk_import(module_name):
        issues.append(StrictSandboxIssue(
            "removed_sdk_import",
            f"pluginsdk 已从插件运行时移除，请迁移到 src.plugin_sdk: {module_name}",
            path,
            "error",
            line,
        ))


def _validate_manifest(plugin_id: str, manifest: dict, plugin_dir: str) -> list[StrictSandboxIssue]:
    """校验插件清单的字段、权限、路由与运行时配置合规性。

    Args:
        plugin_id: 插件标识。
        manifest: 已解析的清单字典。
        plugin_dir: 插件目录（用于定位 plugin.yaml）。

    Returns:
        发现的问题列表。
    """
    issues: list[StrictSandboxIssue] = []
    manifest_path = os.path.join(plugin_dir, "plugin.yaml")

    if manifest.get("api_version") == 2:
        try:
            from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract

            normalize_api_v2_data_contract(manifest)
        except (TypeError, ValueError) as exc:
            issues.append(StrictSandboxIssue(
                "api_v2_data_contract_invalid",
                str(exc),
                manifest_path,
                "error",
            ))
    for key in sorted(set(manifest) - STRICT_MANIFEST_FIELDS):
        issues.append(StrictSandboxIssue("manifest_unknown_field", f"未知 manifest 字段: {key}", manifest_path, "warning"))

    for item in manifest.get("permissions") or []:
        if isinstance(item, str):
            issues.append(StrictSandboxIssue(
                "legacy_permission_format",
                f"权限必须使用对象格式并声明 purpose/effect: {item}",
                manifest_path,
                "error",
            ))
        elif not isinstance(item, dict):
            issues.append(StrictSandboxIssue("invalid_permission_item", f"无效权限声明: {item}", manifest_path))

    for missing in get_missing_permission_requirement_declarations(manifest):
        issues.append(StrictSandboxIssue(
            "permission_missing_purpose_effect",
            f"权限缺少 purpose/effect: {missing['permission']}",
            manifest_path,
        ))

    permissions = set(get_manifest_permission_names(manifest))
    if "*" in permissions and plugin_id not in trusted_builtin_plugin_ids():
        issues.append(StrictSandboxIssue("wildcard_permission", "第三方插件不能审批 '*' 泛化权限", manifest_path))
    if "sandbox.disable" in permissions and plugin_id not in trusted_builtin_plugin_ids():
        issues.append(StrictSandboxIssue("third_party_sandbox_disable", "第三方插件不能把 sandbox.disable 作为常规能力", manifest_path))
    if "network.access" in permissions:
        egress = ((manifest.get("network") or {}).get("egress") or [])
        if not egress:
            issues.append(StrictSandboxIssue(
                "network_access_without_egress",
                "声明 network.access 时应同步声明 network.egress 的 scheme/host/method 范围",
                manifest_path,
                "warning",
            ))

    for route in manifest.get("api_routes") or []:
        if not isinstance(route, dict):
            continue
        path = route.get("path") or "<unknown>"
        if not route.get("required_permission"):
            issues.append(StrictSandboxIssue(
                "api_route_permission_implicit",
                f"API 路由 {path} 必须显式声明 required_permission",
                manifest_path,
                "warning",
            ))
        elif route.get("required_permission") == "allowAny":
            issues.append(StrictSandboxIssue(
                "api_route_allow_any",
                f"API 路由 {path} 公开访问，必须经过安全评审",
                manifest_path,
                "warning",
            ))

    # node_scope 验证：声明 can_command 时需要 node.command 权限
    node_scope = manifest.get("node_scope")
    if isinstance(node_scope, dict):
        if node_scope.get("can_command") and "node.command" not in permissions and "node.*" not in permissions and "*" not in permissions:
            issues.append(StrictSandboxIssue(
                "node_scope_can_command_without_permission",
                "node_scope.can_command 为 true 时需要声明 node.command 权限",
                manifest_path,
                "error",
            ))
        if node_scope.get("all_nodes") and "node.info" not in permissions and "node.*" not in permissions and "*" not in permissions:
            issues.append(StrictSandboxIssue(
                "node_scope_all_nodes_without_permission",
                "node_scope.all_nodes 为 true 时需要声明 node.info 权限",
                manifest_path,
                "warning",
            ))

    # runtime profile 验证：声明 trusted_builtin 时需要插件在白名单中
    runtime = manifest.get("runtime") or {}
    if isinstance(runtime, dict):
        profile = str(runtime.get("profile") or "").strip()
        if profile == "trusted_builtin" and plugin_id not in trusted_builtin_plugin_ids():
            issues.append(StrictSandboxIssue(
                "runtime_profile_trusted_builtin_not_allowed",
                f"第三方插件不能使用 trusted_builtin 运行时配置: {plugin_id}",
                manifest_path,
                "error",
            ))

    return issues


def _is_sdk_context_value(node: ast.AST) -> bool:
    """判断表达式节点是否为 SDK 上下文对象（``ctx`` / ``self.context`` / ``get_context()``）。"""
    if isinstance(node, ast.Name):
        return node.id in {'ctx', 'context'}
    if isinstance(node, ast.Attribute):
        return node.attr == 'context' and isinstance(node.value, ast.Name) and node.value.id in {'self', 'plugin'}
    if isinstance(node, ast.Call):
        if isinstance(node.func, ast.Name):
            return node.func.id == 'get_context'
        if isinstance(node.func, ast.Attribute):
            return node.func.attr == 'get_context'
    return False


def _validate_backend_file(
    plugin_id: str,
    filepath: str,
    root_dir: str,
    *,
    api_v2: bool,
) -> list[StrictSandboxIssue]:
    """静态扫描单个后端 Python 源文件。

    Args:
        plugin_id: 插件标识。
        filepath: 源文件路径。
        root_dir: 插件根目录（用于计算相对路径）。
        api_v2: 清单是否声明 ``api_version: 2``。

    Returns:
        该文件发现的问题列表。
    """
    relpath = _relative(filepath, root_dir)
    try:
        with open(filepath, "r", encoding="utf-8") as fh:
            source = fh.read()
    except UnicodeDecodeError:
        return [StrictSandboxIssue("source_decode_error", "Python 文件不是 UTF-8 编码", relpath)]
    try:
        tree = ast.parse(source, filename=relpath)
    except SyntaxError as exc:
        return [StrictSandboxIssue("source_syntax_error", f"语法错误: {exc}", relpath, line=exc.lineno)]

    issues: list[StrictSandboxIssue] = []
    # 第一遍：收集 os 模块别名（用于检测 os.system() 等调用）
    os_module_aliases: set[str] = {"os"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "os":
                    os_module_aliases.add(alias.asname or alias.name)

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                _append_import_issue(issues, plugin_id, alias.name, relpath, node.lineno, api_v2=api_v2)
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                _append_import_issue(issues, plugin_id, node.module, relpath, node.lineno, api_v2=api_v2)
        elif isinstance(node, ast.Call):
            func = node.func
            if api_v2 and isinstance(func, ast.Attribute) and func.attr in API_V2_LEGACY_DATA_CALLS:
                issues.append(StrictSandboxIssue(
                    'api_v2_legacy_data_call',
                    f'api_version: 2 禁止调用旧数据接口: {func.attr}()',
                    relpath,
                    'error',
                    node.lineno,
                ))
            if isinstance(func, ast.Name) and func.id in DANGEROUS_BUILTIN_CALLS:
                issues.append(StrictSandboxIssue(
                    "dangerous_builtin_call",
                    f"禁止调用危险内置函数: {func.id}()",
                    relpath,
                    "error",
                    node.lineno,
                ))
            elif isinstance(func, ast.Attribute) and func.attr in BLOCKED_OS_RUNTIME_FUNCTIONS:
                if isinstance(func.value, ast.Name) and func.value.id in os_module_aliases:
                    issues.append(StrictSandboxIssue(
                        "dangerous_os_call",
                        f"禁止调用 os.{func.attr}()",
                        relpath,
                        "error",
                        node.lineno,
                    ))
            elif isinstance(func, ast.Attribute) and func.attr == "import_module":
                if isinstance(func.value, ast.Name) and func.value.id == "importlib":
                    issues.append(StrictSandboxIssue("dynamic_import", "禁止使用 importlib.import_module 动态导入", relpath, line=node.lineno))
        elif (
            api_v2
            and isinstance(node, ast.Attribute)
            and node.attr in API_V2_LEGACY_DATA_CONTEXT_ATTRIBUTES
            and _is_sdk_context_value(node.value)
        ):
            issues.append(StrictSandboxIssue(
                'api_v2_legacy_data_context',
                f'api_version: 2 禁止访问 ctx.{node.attr}，必须使用 ctx.data',
                relpath,
                'error',
                node.lineno,
            ))
        # 插件之间禁止互相导入模型，跨插件数据只能经 SDK 声明的接口获取
        elif isinstance(node, ast.ImportFrom) and node.module:
            _check_cross_plugin_model_import(issues, plugin_id, node.module, relpath, node.lineno)
    return issues


def _check_cross_plugin_model_import(
    issues: list[StrictSandboxIssue],
    plugin_id: str,
    module_name: str,
    path: str,
    line: int,
) -> None:
    """检测插件直接导入其他插件的 models 模块。

    同时接受 ``plugins.<plugin-id>.models`` 虚拟包形态与内置插件物理路径
    形态 ``src.plugins.<plugin-id>.models`` / ``src.plugins.<group>.<plugin-id>.models``。
    """
    parts = str(module_name or "").split(".")
    owner_index = -1
    if len(parts) >= 3 and parts[0] == "plugins":
        owner_index = 1
    elif len(parts) >= 3 and parts[0] == "src" and parts[1] == "plugins":
        owner_index = _src_plugins_module_owner_index(parts)
    if (
        owner_index > 0
        and parts[owner_index] != plugin_id
        and len(parts) > owner_index + 1
        and parts[owner_index + 1] == "models"
    ):
        issues.append(StrictSandboxIssue(
            "cross_plugin_model_import",
            f"禁止直接导入其他插件的 models 模块: {module_name}，应通过 SDK 或 plugin_api 访问",
            path,
            "error",
            line,
        ))


def _iter_backend_files(plugin_dir: str) -> Iterable[str]:
    """枚举插件 ``backend/`` 目录下全部 Python 文件。"""
    backend_dir = os.path.join(plugin_dir, "backend")
    if not os.path.isdir(backend_dir):
        return []
    files = []
    for root, _dirs, names in os.walk(backend_dir):
        for name in names:
            if name.endswith(".py"):
                files.append(os.path.join(root, name))
    return files


def validate_plugin_directory(plugin_dir: str) -> StrictSandboxReport:
    """校验单个插件目录（清单 + 全部后端源码）并生成报告。"""
    manifest, issues = _read_manifest(plugin_dir)
    plugin_id = str(manifest.get("id") or os.path.basename(plugin_dir)).strip()
    issues.extend(_validate_manifest(plugin_id, manifest, plugin_dir))
    api_v2 = manifest.get('api_version') == 2
    for filepath in _iter_backend_files(plugin_dir):
        issues.extend(_validate_backend_file(plugin_id, filepath, plugin_dir, api_v2=api_v2))
    return StrictSandboxReport(plugin_id=plugin_id, plugin_dir=plugin_dir, issues=tuple(issues))


def validate_plugins_directory(plugins_dir: str) -> list[StrictSandboxReport]:
    """校验一个插件根下的全部插件（嵌套感知）。

    复用加载器的嵌套感知发现：根下平铺插件（``根/<plugin-id>/``）与一层
    分组目录内的插件（``根/<group>/<plugin-id>/``）都会被枚举；只有直接
    携带 plugin.yaml 的目录才视为插件目录，与原逐层 listdir 的语义一致。
    """
    from src.apps.plugin.core.loader import PluginLoader

    reports: list[StrictSandboxReport] = []
    if not os.path.isdir(plugins_dir):
        return reports
    for plugin_dir in sorted(PluginLoader().discover_plugin_dirs(str(plugins_dir))):
        reports.append(validate_plugin_directory(plugin_dir))
    return reports


def build_strict_sandbox_summary(reports: Iterable[StrictSandboxReport]) -> dict:
    """汇总多份检查报告为统计摘要。

    Args:
        reports: 各插件的检查报告。

    Returns:
        含总数、通过 / 未通过数、问题计数与逐插件明细的摘要字典。
    """
    report_list = list(reports)
    issue_count = sum(len(report.issues) for report in report_list)
    error_count = sum(1 for report in report_list for issue in report.issues if issue.severity == "error")
    warning_count = sum(1 for report in report_list for issue in report.issues if issue.severity == "warning")
    return {
        "total": len(report_list),
        "valid": sum(1 for report in report_list if report.valid),
        "invalid": sum(1 for report in report_list if not report.valid),
        "issues": issue_count,
        "errors": error_count,
        "warnings": warning_count,
        "plugins": [report.to_dict() for report in report_list],
    }
