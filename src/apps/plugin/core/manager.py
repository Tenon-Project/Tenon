"""插件核心管理器：编排插件发现、加载、安装、启用、升级、卸载与运行时状态。"""
import os
import re
import json
import hashlib
import shutil
import tempfile
import subprocess
import zipfile
import tarfile
import asyncio
import threading
import time
import traceback
import uuid
from collections import OrderedDict
from functools import wraps
from pathlib import Path
from typing import Any, Callable, Concatenate, Dict, List, Optional, ParamSpec, Tuple, TypeVar, TYPE_CHECKING

from asgiref.sync import sync_to_async
from channels.db import database_sync_to_async
from django.conf import settings
from src.apps.plugin.core.file_paths import check_data_dir, validate_package_data
from src.apps.plugin.core.data_migration import migrate_plugin_data
from django.db import connection
from src.util.logger import Log
from src.apps.node_manager.rpc import default_plugin_rpc
from src.apps.plugin.core.database import (
    PluginModelRegistry,
    normalize_database_models,
    normalize_plugin_table_name,
)
from src.apps.plugin.core.loader import PluginLoader, manifest_disables_sandbox
from src.apps.plugin.core.loader import normalize_plugin_agreements, normalize_plugin_dependencies
from src.apps.plugin.core.retired_contracts import RETIRED_CONTRACTS_KEY
from src.apps.plugin.core.event_bus import EventBus
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.core.sandbox import PluginSandbox, PluginExecutionError
from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.port_adapters import StoragePortAdapter
from src.apps.plugin.core.venv_manager import plugin_venv_manager
from src.apps.plugin.base import BasePlugin
from src.apps.plugin.core.definitions import delete_plugin_definitions
from src.apps.plugin.permissions import (
    get_declared_capability_approval_ids,
    get_manifest_approval_ids,
    get_effective_permission_names,
    get_manifest_permission_names,
    get_permission_requirement_details,
    get_permissions_requiring_approval,
)
from src.util.cache_keys import CACHE_KEY_PLUGIN_DATA_PURGE, CACHE_KEY_PLUGIN_UNINSTALL, CACHE_TTL_PLUGIN_DATA_PURGE

if TYPE_CHECKING:
    from src.apps.plugin.core.node_bundle import NodePluginBundleService


MAX_RUNTIME_CACHE_ENTRIES = 1024
MAX_UNINSTALL_CACHE_KEYS = 1024
MAX_PLUGIN_ZIP_COMPRESSION_RATIO = 100
MIN_PLUGIN_ZIP_RATIO_CHECK_BYTES = 1024 * 1024
#: 插件包解压总量上限（按实际写盘字节累计），防篡改头部或多成员 Zip/Tar Bomb。
MAX_PLUGIN_ARCHIVE_TOTAL_BYTES = 256 * 1024 * 1024
PLUGIN_DELETE_CLEANUP_KEYS = frozenset({
    'registered_data',
    'object_storage',
    'local_data',
})
PLUGIN_TEXT_SOURCE_SUFFIXES = frozenset({
    '.py',
    '.js',
    '.jsx',
    '.ts',
    '.tsx',
    '.vue',
    '.mjs',
    '.cjs',
    '.sh',
    '.bash',
})
PLUGIN_RUNTIME_DOWNLOAD_PATTERNS = (
    r'\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sh|bash|python|python3|node|perl|php)\b',
    r'\b(?:pip|pip3|uv|npm|pnpm|yarn|bun)\s+(?:install|add)\s+https?://',
    r'\bimportScripts\s*\(\s*[\'"]https?://',
    r'\beval\s*\([^)]*\bfetch\s*\(',
    r'\bnew\s+Function\s*\([^)]*\bfetch\s*\(',
    r'\bos\.system\s*\([^)]*\b(?:curl|wget)\b[^)]*\|\s*(?:sh|bash|python|python3|node)\b',
    r'\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\([^)]*\b(?:curl|wget)\b[^)]*\|\s*(?:sh|bash|python|python3|node)\b',
)


LifecycleParams = ParamSpec('LifecycleParams')
LifecycleResult = TypeVar('LifecycleResult')


def _serialize_plugin_lifecycle(
    method: Callable[Concatenate['PluginManager', LifecycleParams], LifecycleResult],
) -> Callable[Concatenate['PluginManager', LifecycleParams], LifecycleResult]:
    """确保同一宿主进程内的插件生命周期操作串行执行。"""
    @wraps(method)
    def wrapped(
        manager: 'PluginManager',
        *args: LifecycleParams.args,
        **kwargs: LifecycleParams.kwargs,
    ) -> LifecycleResult:
        """在插件生命周期锁保护下执行原方法。"""
        with manager._lifecycle_lock:
            return method(manager, *args, **kwargs)

    return wrapped


def normalize_plugin_delete_cleanup_options(value: object | None) -> dict[str, bool]:
    """规范化删除插件时可选的数据清理范围。"""
    if not isinstance(value, dict):
        value = {}
    return {
        key: bool(value.get(key, False))
        for key in sorted(PLUGIN_DELETE_CLEANUP_KEYS)
    }


def _put_bounded(cache: OrderedDict, key: str, value, max_entries: int):
    """向有界 OrderedDict 写入条目，超出上限时淘汰最旧项。"""
    cache[key] = value
    cache.move_to_end(key)
    while len(cache) > max_entries:
        cache.popitem(last=False)


def _json_safe_manifest(value: Any):
    """将 manifest 值转换为 JSON 安全结构（可调用对象转为点分名）。"""
    if callable(value):
        module = value.__module__
        qualname = value.__qualname__ or value.__name__
        return f'{module}.{qualname}'.strip('.')
    if isinstance(value, dict):
        return {str(key): _json_safe_manifest(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe_manifest(item) for item in value]
    return value


class SandboxNotConfirmedError(Exception):
    """插件禁用沙箱保护时，需用户确认后才能启用。"""

    def __init__(self, plugin_id: str):
        """记录插件标识并构造确认提示。"""
        self.plugin_id = plugin_id
        super().__init__(f"插件 {plugin_id} 禁用了沙箱保护，需要用户确认后才能启用")


class PermissionNotApprovedError(Exception):
    """插件声明的权限未经审批时抛出。"""

    def __init__(
        self,
        plugin_id: str,
        unapproved: list,
        permission_details: list = None,
        permission_approvals: list = None,
    ):
        """记录插件标识、未审批权限与审批信息。"""
        self.plugin_id = plugin_id
        self.unapproved = unapproved
        self.permission_details = permission_details or []
        self.permission_approvals = permission_approvals or []
        super().__init__(f"插件 {plugin_id} 以下权限需要审批: {', '.join(unapproved)}")


class PluginAgreementRequiredError(Exception):
    """插件协议尚未全部同意时抛出。"""

    def __init__(self, plugin_id: str, agreements: list, usage_guide=None):
        """记录插件标识、待同意协议与使用指南。"""
        self.plugin_id = plugin_id
        self.agreements = agreements
        self.usage_guide = usage_guide
        names = ', '.join(item.get('id', '') for item in agreements)
        super().__init__(f"插件 {plugin_id} 以下协议需要同意: {names}")


class PluginDependencyError(Exception):
    """插件依赖缺失或未启用时抛出。"""

    def __init__(self, plugin_id: str, missing_or_disabled: list, message: str = ''):
        """记录插件标识、缺失依赖与可选消息。"""
        self.plugin_id = plugin_id
        self.missing_or_disabled = missing_or_disabled
        self.message = message
        names = ', '.join(missing_or_disabled)
        super().__init__(message or f"插件 {plugin_id} 依赖未启用: {names}")


class PluginDependencyEnableConfirmationRequiredError(Exception):
    """启用插件需连带启用已安装依赖时，需用户确认。"""

    def __init__(self, plugin_id: str, dependencies: list):
        """记录插件标识与需连带启用的依赖。"""
        self.plugin_id = plugin_id
        self.dependencies = dependencies
        names = ', '.join(item.get('id', '') for item in dependencies)
        super().__init__(f"插件 {plugin_id} 依赖以下已安装插件，需要确认一起启用: {names}")


def _parse_version(version: str):
    """从版本字符串提取数字段，组成可比较的整数元组。"""
    parts = []
    for item in re.findall(r'\d+', str(version or '')):
        parts.append(int(item))
    return tuple(parts or [0])


def _compare_versions(left: str, right: str) -> int:
    """比较两个版本号，返回 -1、0 或 1。"""
    left_parts = list(_parse_version(left))
    right_parts = list(_parse_version(right))
    width = max(len(left_parts), len(right_parts))
    left_parts.extend([0] * (width - len(left_parts)))
    right_parts.extend([0] * (width - len(right_parts)))
    if left_parts < right_parts:
        return -1
    if left_parts > right_parts:
        return 1
    return 0


def _get_first_super_admin_user():
    """返回首个可用的超级管理员用户，无则返回 None。"""
    from src.apps.user_manager.models import User

    return (
        User.objects.filter(
            role_assignments__role__key='super_admin',
            role_assignments__role__disable=False,
        )
        .order_by('id')
        .first()
    )


def _version_satisfies(installed: str, requirement: str) -> bool:
    """判断已安装版本是否满足版本约束表达式。"""
    requirement = str(requirement or '').strip()
    if not requirement:
        return True
    for operator in ('>=', '<=', '==', '>', '<'):
        if requirement.startswith(operator):
            target = requirement[len(operator):].strip()
            comparison = _compare_versions(installed, target)
            if operator == '>=':
                return comparison >= 0
            if operator == '<=':
                return comparison <= 0
            if operator == '==':
                return comparison == 0
            if operator == '>':
                return comparison > 0
            if operator == '<':
                return comparison < 0
    return _compare_versions(installed, requirement) == 0


def _is_repaired_plugin_schema_error(error_message: str) -> bool:
    """判断错误是否源于已修复的插件表结构缺列问题。"""
    message = str(error_message or '').lower()
    if not message:
        return False
    repaired_columns = (
        'plugin.accepted_agreements',
        'accepted_agreements',
        'plugin.install_source',
        'install_source',
    )
    return 'column' in message and any(column in message for column in repaired_columns)


def _sync_manifest_definitions_if_possible(plugin_id: str, manifest: Dict, deactivate_missing: bool = True):
    """尽力同步 manifest 定义项，失败仅记录错误不中断流程。"""
    try:
        from src.apps.plugin.core.definitions import sync_manifest_definitions
        sync_manifest_definitions(plugin_id, manifest, deactivate_missing=deactivate_missing)
    except Exception as e:
        Log.error(f"[PluginManager] 同步插件 {plugin_id} 定义项失败（定义表可能残留旧状态）: {e}")


def _normalize_icon(icon_raw) -> dict:
    """规范化插件图标配置。

    支持格式:
    - 字符串: "mdi:mdi-puzzle-outline" → {"type": "mdi", "value": "mdi-puzzle-outline"}
    - 字符串: "🎮" → {"type": "emoji", "value": "🎮"}
    - 字符串: "https://..." → {"type": "image", "url": "..."}
    - 字典: 直接返回（带校验）
    """
    if not icon_raw:
        return {"type": "mdi", "value": "mdi-puzzle-outline"}

    if isinstance(icon_raw, str):
        s = icon_raw.strip()
        if s.startswith('mdi:'):
            return {"type": "mdi", "value": s[4:]}
        if s.startswith('http://') or s.startswith('https://'):
            return {"type": "image", "url": s}
        if s.startswith('<svg'):
            return {"type": "svg", "value": s}
        # Emoji 检测: 单个或少量 Unicode 字符
        if len(s) <= 8 and any(ord(c) > 0x1F000 for c in s):
            return {"type": "emoji", "value": s}
        return {"type": "mdi", "value": s}

    if isinstance(icon_raw, dict):
        icon_type = icon_raw.get('type', 'mdi')
        if icon_type == 'mdi':
            return {"type": "mdi", "value": icon_raw.get('value', 'mdi-puzzle-outline')}
        if icon_type == 'emoji':
            return {
                "type": "emoji",
                "value": icon_raw.get('value', '🔌'),
                "background": icon_raw.get('background', ''),
            }
        if icon_type == 'image':
            url = icon_raw.get('url', '')
            return {"type": "image", "url": url}
        if icon_type == 'svg':
            return {"type": "svg", "value": icon_raw.get('value', '')}
        if icon_type == 'font':
            return {
                "type": "font",
                "class": icon_raw.get('class', ''),
                "background": icon_raw.get('background', ''),
            }
        return icon_raw

    return {"type": "mdi", "value": "mdi-puzzle-outline"}


class PluginManager:
    """插件生命周期管理器（单例）：编排发现、加载、安装、升级、卸载与运行时状态。"""

    _instance = None
    _instance_lock = threading.Lock()
    _uninstall_cache_keys: OrderedDict[str, None] = OrderedDict()
    _uninstall_lock = threading.RLock()

    def __new__(cls):
        """创建或返回单例实例，并初始化内部组件。"""
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._lifecycle_lock = threading.RLock()
                    cls._instance._loader = PluginLoader()
                    cls._instance._event_bus = EventBus()
                    cls._instance._registry = PluginRegistry()
                    cls._instance._sandbox = PluginSandbox()
                    cls._instance._watcher_task = None
                    cls._instance._loading_plugins = set()
                    cls._instance._enabling_plugins = set()
                    cls._instance._restore_failures = {}
                    cls._instance._reconcile_lock = threading.Lock()
                    cls._instance._runtime_errors = OrderedDict()
                    cls._instance._runtime_capabilities = OrderedDict()
                    cls._instance._node_bundle_service = None
        return cls._instance

    @classmethod
    def reset(cls):
        """重置单例与卸载缓存键（主要用于测试隔离）。"""
        with cls._instance_lock:
            cls._instance = None
        with cls._uninstall_lock:
            cls._uninstall_cache_keys.clear()

    @property
    def event_bus(self) -> EventBus:
        """返回事件总线。"""
        return self._event_bus

    @property
    def registry(self) -> PluginRegistry:
        """返回插件注册表。"""
        return self._registry

    @property
    def sandbox(self) -> PluginSandbox:
        """返回插件沙箱。"""
        return self._sandbox

    def get_plugins_dir(self) -> str:
        """返回外置插件根目录。"""
        from django.conf import settings
        return settings.PLUGINS_DIR

    def get_builtin_plugins_dirs(self) -> List[str]:
        """内置插件根目录列表（随源码交付，只读；组目录内嵌套一层插件）。"""
        from django.conf import settings
        return [settings.BUILTIN_PLUGINS_DIR]

    def iter_plugin_roots(self) -> List[Tuple[str, bool]]:
        """遍历全部插件根目录，返回 ``(根路径, 是否内置根)`` 列表。

        内置根在前：目录名冲突时内置插件优先解析，外置安装入口则直接
        拒绝与内置插件重名（见 ``_assert_external_install_allowed``）。
        """
        roots = [(path, True) for path in self.get_builtin_plugins_dirs()]
        roots.append((self.get_plugins_dir(), False))
        return roots

    def discover_all_plugin_dirs(self) -> List[Tuple[str, str, bool]]:
        """发现全部插件目录，返回 ``(插件目录绝对路径, 目录名, 是否内置)`` 列表。"""
        results: List[Tuple[str, str, bool]] = []
        for root, is_builtin in self.iter_plugin_roots():
            for plugin_dir in self._loader.discover_plugin_dirs(root):
                results.append((plugin_dir, os.path.basename(plugin_dir), is_builtin))
        return results

    def resolve_plugin_dir(self, directory_name: str) -> Tuple[str, bool]:
        """按目录名在全部插件根中解析插件目录。

        Args:
            directory_name: 插件磁盘目录名（basename）。

        Returns:
            ``(插件目录绝对路径, 是否内置)``；未找到时路径为空字符串。
        """
        for plugin_dir, name, is_builtin in self.discover_all_plugin_dirs():
            if name == directory_name:
                return plugin_dir, is_builtin
        return '', False

    def is_builtin_plugin(self, directory_name: str) -> bool:
        """判断目录名是否解析为内置插件（位于内置插件根之下）。"""
        plugin_dir, is_builtin = self.resolve_plugin_dir(directory_name)
        return bool(plugin_dir) and is_builtin

    def _assert_external_install_target(self, plugin_id: str) -> None:
        """校验外置安装目标不与内置插件冲突。

        Args:
            plugin_id: 待安装插件 id。

        Raises:
            ValueError: 内置插件根下已存在同名插件时抛出。
        """
        if self.is_builtin_plugin(plugin_id):
            raise ValueError(f"插件 {plugin_id} 为内置插件，禁止通过安装流程覆盖")


    def _is_path_inside(self, base_path: str, candidate_path: str) -> bool:
        """判断候选路径是否位于基准路径之内。"""
        base_real = os.path.realpath(base_path)
        candidate_real = os.path.realpath(candidate_path)
        try:
            return os.path.commonpath([base_real, candidate_real]) == base_real
        except ValueError:
            return False

    def _assert_no_symlinks_or_special_files(self, directory: str):
        """递归检查目录内是否存在符号链接、硬链接、设备文件或 FIFO，存在则抛出异常。"""
        for root, dirs, files in os.walk(directory):
            for name in dirs + files:
                path = os.path.join(root, name)
                try:
                    st = os.lstat(path)
                except OSError:
                    continue
                import stat
                mode = st.st_mode
                # 拒绝符号链接
                if stat.S_ISLNK(mode):
                    raise ValueError(f"插件目录包含符号链接，已拒绝安装: {os.path.relpath(path, directory)}")
                # 拒绝设备文件、FIFO、socket
                if stat.S_ISBLK(mode) or stat.S_ISCHR(mode) or stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode):
                    raise ValueError(f"插件目录包含特殊文件，已拒绝安装: {os.path.relpath(path, directory)}")
                # 拒绝硬链接（nlink > 1 且非目录）
                if not stat.S_ISDIR(mode) and st.st_nlink > 1:
                    raise ValueError(f"插件目录包含硬链接文件，已拒绝安装: {os.path.relpath(path, directory)}")

    def _assert_no_hidden_runtime_downloads(self, directory: str):
        """拒绝明显的运行时代码下载/管道执行片段，避免包审计被绕过。"""
        import re

        compiled = [re.compile(pattern, re.IGNORECASE | re.DOTALL) for pattern in PLUGIN_RUNTIME_DOWNLOAD_PATTERNS]
        for root, _, files in os.walk(directory):
            for name in files:
                if os.path.splitext(name)[1] not in PLUGIN_TEXT_SOURCE_SUFFIXES:
                    continue
                path = os.path.join(root, name)
                try:
                    with open(path, 'r', encoding='utf-8') as fh:
                        text = fh.read()
                except (OSError, UnicodeDecodeError):
                    continue
                if any(pattern.search(text) for pattern in compiled):
                    raise ValueError(f"插件目录包含隐藏运行时代码下载逻辑，已拒绝安装: {os.path.relpath(path, directory)}")

    def sync_plugin_manifests(self) -> List[str]:
        """仅登记插件清单，不导入插件代码或创建运行时。

        该入口用于数据库初始化前同步 ``plugin.yaml`` 元数据，使内置认证
        适配器可以被系统启动同步（``apps.install.services.system_sync``）
        识别，同时避免启动脚本提前完整加载插件并在 Daphne 进程中重复执
        行一遍。
        """
        plugins_dir = self.get_plugins_dir()
        if not os.path.isdir(plugins_dir):
            os.makedirs(plugins_dir, exist_ok=True)
            Log.debug("[PluginManager] 外置插件目录已创建")

        discovered = self.discover_all_plugin_dirs()
        registered: List[str] = []
        Log.info(f"[PluginManager] 发现 {len(discovered)} 个插件清单")
        for plugin_dir, dir_name, is_builtin in discovered:
            try:
                manifest = self._loader.load_manifest(plugin_dir)
                plugin_id = str(manifest.get('id') or dir_name)
                self._sync_manifest_to_db(
                    manifest,
                    dir_name,
                    sandbox_disabled=manifest_disables_sandbox(manifest),
                    is_builtin=is_builtin,
                )
                registered.append(plugin_id)
            except Exception as exc:
                Log.error(f"[PluginManager] 登记插件 {dir_name} 失败: {exc}")
                self._mark_plugin_error(dir_name, str(exc))
        return registered

    @_serialize_plugin_lifecycle
    def load_all_plugins(self):
        """发现并按依赖顺序加载全部已启用插件，构建运行时注册表。"""
        plugins_dir = self.get_plugins_dir()
        if not os.path.isdir(plugins_dir):
            os.makedirs(plugins_dir, exist_ok=True)
            Log.debug("[PluginManager] 外置插件目录已创建")

        self._sandbox.activate()
        try:
            discovered = self.discover_all_plugin_dirs()
            Log.info(f"[PluginManager] 发现 {len(discovered)} 个插件")

            plugin_entries = []
            for plugin_dir, dir_name, is_builtin in discovered:
                try:
                    manifest = self._loader.load_manifest(plugin_dir)
                    sandbox_disabled = manifest_disables_sandbox(manifest)

                    db_plugin = self._sync_manifest_to_db(
                        manifest, dir_name,
                        sandbox_disabled=sandbox_disabled, is_builtin=is_builtin,
                    )

                    if db_plugin and db_plugin.status != 'enabled':
                        Log.info(f"[PluginManager] 插件 {db_plugin.name} 状态为 {db_plugin.status}，跳过加载")
                        continue

                    plugin_entries.append({
                        'dir_name': dir_name,
                        'plugin_dir': plugin_dir,
                        'manifest': manifest,
                        'sandbox_disabled': sandbox_disabled,
                        'db_plugin': db_plugin,
                        'apply_retirement': is_builtin and bool(manifest.get(RETIRED_CONTRACTS_KEY)),
                    })
                except Exception as e:
                    Log.error(f"[PluginManager] 登记插件 {dir_name} 失败: {e}")
                    self._mark_plugin_error(dir_name, str(e))

            try:
                ordered_entries = self._order_plugin_entries_by_dependencies(plugin_entries)
            except Exception as e:
                Log.error(f"[PluginManager] 插件依赖排序失败: {e}")
                for entry in plugin_entries:
                    self._mark_plugin_error(entry['dir_name'], str(e))
                ordered_entries = []

            for entry in ordered_entries:
                dir_name = entry['dir_name']
                plugin_dir = entry['plugin_dir']
                manifest = entry['manifest']
                plugin_id = manifest.get('id', dir_name)
                sandbox_disabled = entry['sandbox_disabled']
                db_plugin = entry['db_plugin']
                try:
                    if sandbox_disabled and not db_plugin.sandbox_confirmed:
                        self._mark_plugin_error_by_id(plugin_id, '插件禁用了沙箱保护，尚未确认，已跳过加载')
                        continue

                    self._assert_dependencies_enabled(plugin_id, manifest.get('dependencies', []))
                    self._ensure_required_dependencies_loaded(plugin_id, manifest.get('dependencies', []))
                    self._assert_agreements_accepted(plugin_id, manifest)
                    self._assert_permissions_approved(plugin_id, manifest)
                    runtime_permissions = self._get_effective_permissions(plugin_id, manifest)

                    plugin = self._loader.load_plugin(
                        plugin_dir,
                        sandbox_disabled=sandbox_disabled,
                        permissions_override=runtime_permissions,
                        approved_capability_ids=self._get_approved_permissions(plugin_id),
                        **({'apply_retirement': True} if entry['apply_retirement'] else {}),
                    )
                    self._enforce_effective_manifest_approvals(
                        plugin_id,
                        plugin,
                        sandbox_disabled=sandbox_disabled,
                    )
                    self._cache_runtime_capabilities(plugin_id, plugin.context.capability_set)
                    self._registry.register_plugin(plugin, plugin.context)
                    self._clear_plugin_error(plugin_id)
                    if manifest.get('gateway_services'):
                        try:
                            from src.apps.plugin.services.gateway.lifecycle import reconcile_plugin_gateway_services

                            reconcile_plugin_gateway_services(plugin_id, manifest)
                        except Exception as gw_exc:
                            Log.warning(f"[PluginManager] 启动对账插件 {plugin_id} 网关静态服务失败: {gw_exc}")
                except Exception as e:
                    Log.error(f"[PluginManager] 加载插件 {dir_name} 失败: {e}")
                    self._mark_plugin_error(dir_name, str(e))
                    self._publish_load_failed_event(plugin_id, e)

            self._register_dynamic_urls()
            # 把已落库的插件工具模块重新投影进 Agent 工具注册表。工具注册
            # 是进程内状态，而插件可能是在别的进程里注册的，或本进程刚重启
            # （数据库有记录但内存表为空）——不在这里补一次，重启后 Agent
            # 就看不到任何插件贡献的工具。
            self._sync_agent_tools()
        finally:
            self._sandbox.deactivate()

    @staticmethod
    def _sync_agent_tools() -> None:
        """把数据库中已登记的插件工具模块同步进 Agent 工具注册表。

        失败只记警告：Agent 工具不可用不应让插件整体加载失败。
        """
        try:
            from src.apps.agent.tools.plugin_tools import sync_plugin_agent_tools

            sync_plugin_agent_tools()
        except Exception as e:
            Log.warning(f"[PluginManager] 同步插件 Agent 工具失败: {e}")

    def runtime_transitioning(self, plugin_id: str) -> bool:
        info = self._loader.get_loaded_plugin(plugin_id)
        return (plugin_id in self._loading_plugins or plugin_id in self._enabling_plugins
                or bool(info and info.get("ready") is False))

    def reconcile_runtime_state(self) -> Dict[str, List[str]]:
        if not self._reconcile_lock.acquire(blocking=False):
            return {"loaded": [], "unloaded": []}
        try:
            return self._reconcile_plugins()
        finally:
            self._reconcile_lock.release()

    def _reconcile_plugins(self) -> Dict[str, List[str]]:
        """按数据库期望状态恢复当前宿主进程缺失的插件运行时。

        插件注册表属于进程内状态；当另一个宿主进程通过 API 启用插件时，
        Worker、Scheduler 等常驻进程需要在无需重启的前提下补载对应运行时。
        本方法仅恢复数据库中已经启用的插件，不改变用户期望状态。
        """
        from src.apps.plugin.models import Plugin as PluginModel

        db_plugins = {
            db_plugin.name: db_plugin
            for db_plugin in PluginModel.objects.only(
                'name',
                'status',
            ).order_by('name')
        }
        with self._lifecycle_lock:
            loaded_plugin_ids = set(self._registry.get_all_plugins())
        unloaded: List[str] = []
        for plugin_id in sorted(loaded_plugin_ids):
            db_plugin = db_plugins.get(plugin_id)
            if db_plugin is not None and db_plugin.status == 'enabled':
                continue
            try:
                with self._lifecycle_lock:
                    if PluginModel.objects.filter(name=plugin_id, status="enabled").exists():
                        continue
                    self._unload_runtime_plugin(plugin_id)
            except Exception as exc:
                Log.warning(f"[PluginManager] 插件 {plugin_id} 运行时自动卸载失败: {exc}")
                continue
            unloaded.append(plugin_id)

        enabled_plugin_ids = {
            plugin_id
            for plugin_id, db_plugin in db_plugins.items()
            if db_plugin.status == 'enabled'
        }
        for plugin_id in set(self._restore_failures) - (enabled_plugin_ids - loaded_plugin_ids):
            del self._restore_failures[plugin_id]
        missing_entries = []
        for db_plugin in PluginModel.objects.filter(
            name__in=enabled_plugin_ids - loaded_plugin_ids, status='enabled',
        ).only('name', 'directory_name', 'manifest').order_by('name'):
            manifest = db_plugin.manifest or {'id': db_plugin.name}
            dependencies = normalize_plugin_dependencies(
                manifest.get('id', db_plugin.name),
                manifest.get('dependencies', []),
            )
            if any(
                not dependency.get('optional')
                and dependency['id'] not in enabled_plugin_ids
                for dependency in dependencies
            ):
                continue
            missing_entries.append({
                'dir_name': db_plugin.directory_name,
                'manifest': manifest,
            })

        loaded: List[str] = []
        unavailable = set()
        for entry in self._order_plugin_entries_by_dependencies(missing_entries):
            plugin_id = entry['manifest'].get('id', entry['dir_name'])
            if self._registry.get_plugin(plugin_id):
                continue
            dependencies = normalize_plugin_dependencies(plugin_id, entry["manifest"].get("dependencies", []))
            failures, retry_at = self._restore_failures.get(plugin_id, (0, 0))
            if time.monotonic() < retry_at or any(
                not dep.get("optional") and dep["id"] in unavailable for dep in dependencies
            ):
                unavailable.add(plugin_id)
                continue
            try:
                with self._lifecycle_lock:
                    if self._registry.get_plugin(plugin_id):
                        continue
                    if not PluginModel.objects.filter(name=plugin_id, status="enabled").exists():
                        unavailable.add(plugin_id)
                        continue
                    self.enable_plugin(
                        plugin_id,
                        confirm_sandbox_disable=False,
                        _restore_dependents=False,
                    )
            except Exception as exc:
                unavailable.add(plugin_id)
                delay = min(300, 5 * 2 ** min(failures, 6))
                self._restore_failures[plugin_id] = (failures + 1, time.monotonic() + delay)
                Log.warning(f"[PluginManager] 插件 {plugin_id} 运行时自动恢复失败: {exc}")
                continue
            self._restore_failures.pop(plugin_id, None)
            loaded.append(plugin_id)

        return {
            'loaded': loaded,
            'unloaded': unloaded,
        }

    @_serialize_plugin_lifecycle
    def load_plugin(self, plugin_id: str, confirm_sandbox_disable: bool = False) -> BasePlugin:
        """加载单个插件：校验沙箱、依赖、协议与权限后构建运行时并注册。"""
        if plugin_id in self._loading_plugins:
            raise PluginDependencyError(
                plugin_id,
                ['循环依赖'],
                f"插件 {plugin_id} 存在循环依赖或重复加载",
            )
        discovered = self.discover_all_plugin_dirs()

        self._loading_plugins.add(plugin_id)
        self._sandbox.activate()
        try:
            for plugin_dir, dir_name, is_builtin in discovered:
                try:
                    manifest = self._loader.load_manifest(plugin_dir)
                except Exception as e:
                    if dir_name == plugin_id:
                        self._mark_plugin_error(dir_name, str(e))
                        Log.error(f"[PluginManager] 读取插件 {plugin_id} 清单失败: {e}")
                        raise
                    Log.debug(f"[PluginManager] 跳过无关插件目录 {dir_name}: {e}")
                    continue

                if manifest.get('id') != plugin_id:
                    continue

                try:
                    sandbox_disabled = manifest_disables_sandbox(manifest)
                    db_plugin = self._sync_manifest_to_db(
                        manifest, dir_name,
                        sandbox_disabled=sandbox_disabled, is_builtin=is_builtin,
                    )
                    if sandbox_disabled and not (confirm_sandbox_disable or db_plugin.sandbox_confirmed):
                        raise SandboxNotConfirmedError(plugin_id)
                    self._assert_dependencies_enabled(plugin_id, manifest.get('dependencies', []))
                    self._ensure_required_dependencies_loaded(plugin_id, manifest.get('dependencies', []))
                    self._assert_agreements_accepted(plugin_id, manifest)
                    self._assert_permissions_approved(plugin_id, manifest)
                    runtime_permissions = self._get_effective_permissions(plugin_id, manifest)
                    plugin = self._loader.load_plugin(
                        plugin_dir,
                        sandbox_disabled=sandbox_disabled,
                        permissions_override=runtime_permissions,
                        approved_capability_ids=self._get_approved_permissions(plugin_id),
                        **({'apply_retirement': True} if is_builtin and manifest.get(RETIRED_CONTRACTS_KEY) else {}),
                    )
                    self._enforce_effective_manifest_approvals(
                        plugin_id,
                        plugin,
                        sandbox_disabled=sandbox_disabled,
                    )
                    self._cache_runtime_capabilities(plugin_id, plugin.context.capability_set)
                    self._registry.register_plugin(plugin, plugin.context)
                    self._sync_plugin_to_db(plugin, sandbox_disabled=sandbox_disabled)
                    self._clear_plugin_error(plugin_id)
                    self._register_dynamic_urls()
                    return plugin
                except (PermissionNotApprovedError, PluginAgreementRequiredError, SandboxNotConfirmedError):
                    raise
                except Exception as e:
                    from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

                    capture_plugin_error_dump(
                        plugin_id,
                        e,
                        context=PluginDumpContext(phase="plugin.lifecycle", callable_name="load_plugin"),
                    )
                    self._mark_plugin_error_by_id(plugin_id, str(e))
                    Log.bind(plugin_id=plugin_id).error(f"[PluginManager] 加载插件 {plugin_id} 失败: {e}")
                    raise
        finally:
            self._loading_plugins.discard(plugin_id)
            self._sandbox.deactivate()

        raise ValueError(f"插件 {plugin_id} 未找到")

    def install_plugin(self, plugin_id: str, confirm_sandbox_disable: bool = False) -> dict:
        """登记本地插件目录，但不加载插件运行时代码。"""
        discovered = self.discover_all_plugin_dirs()

        for plugin_dir, dir_name, is_builtin in discovered:
            try:
                manifest = self._loader.load_manifest(plugin_dir)
            except Exception as exc:
                if dir_name == plugin_id:
                    self._mark_plugin_error(dir_name, str(exc))
                    raise
                Log.debug(f"[PluginManager] 跳过无关插件目录 {dir_name}: {exc}")
                continue

            if manifest.get('id') != plugin_id:
                continue

            sandbox_disabled = manifest_disables_sandbox(manifest)
            if sandbox_disabled and not confirm_sandbox_disable:
                raise SandboxNotConfirmedError(plugin_id)

            db_plugin = self._sync_manifest_to_db(
                manifest,
                dir_name,
                sandbox_disabled=sandbox_disabled,
                is_builtin=is_builtin,
            )
            lifecycle_run = self._record_lifecycle_run(
                plugin_id,
                'pre_install',
                'running',
                metadata={'source': 'directory', 'directory': dir_name},
            )
            try:
                self._finish_lifecycle_run(lifecycle_run, 'succeeded')
                self._record_lifecycle_run(
                    plugin_id,
                    'post_install',
                    'succeeded',
                    metadata={'source': 'directory', 'directory': dir_name},
                )
                self._clear_plugin_error(plugin_id)
            except Exception as exc:
                Log.error(f"[PluginManager] 记录插件 {plugin_id} 目录安装生命周期失败（恢复逻辑丢失）: {exc}")
            return {
                'status': db_plugin.status,
                'plugin_id': plugin_id,
                'manifest': manifest,
            }

        raise ValueError(f"插件 {plugin_id} 未找到")

    @_serialize_plugin_lifecycle
    def ensure_plugin_runtime_loaded(self, plugin_id: str) -> BasePlugin | None:
        """确保已启用插件的运行时对象存在，但不触发数据库写入。

        训练插件的 HTTP 路由 / 运行时 API 允许在服务进程冷启动后按需加载，
        这样即使插件尚未被显式 enable，也不会因为运行时注册表为空直接返回
        路由未找到。
        """
        existing = self._registry.get_plugin(plugin_id)
        if existing:
            return existing

        # loader 已加载但 registry 未注册属异常状态（并发按需加载完成了
        # loader 侧但共享注册表尚未写入）：直接把现有实例补注册并返回，
        # 不得再执行整轮 load_plugin——重复加载会二次注册 Guard 类型、
        # Agent 工具等宿主资源，与在途注册相撞报「受控操作类型重复」。
        loaded_info = self._loader.get_loaded_plugin(plugin_id)
        loaded = loaded_info.get('instance') if loaded_info else None
        if loaded is not None:
            Log.warning(f"[PluginManager] 插件 {plugin_id} 已在 loader 中加载但未在 registry 中注册，补注册现有实例")
            self._registry.register_plugin(loaded, loaded.context)
            return loaded

        from src.apps.plugin.models import Plugin as PluginModel

        db_plugin = PluginModel.objects.filter(name=plugin_id).first()
        if not db_plugin or db_plugin.status != 'enabled':
            return None

        manifest_info = self._get_manifest_for_plugin(plugin_id)
        if not manifest_info:
            return None

        manifest, _dir_name, plugin_dir = manifest_info
        sandbox_disabled = manifest_disables_sandbox(manifest)
        if sandbox_disabled and not db_plugin.sandbox_confirmed:
            raise SandboxNotConfirmedError(plugin_id)

        self._assert_dependencies_enabled(plugin_id, manifest.get('dependencies', []))
        self._ensure_required_dependencies_loaded(plugin_id, manifest.get('dependencies', []))
        self._assert_agreements_accepted(plugin_id, manifest)
        self._assert_permissions_approved(plugin_id, manifest)

        runtime_permissions = self._get_effective_permissions(plugin_id, manifest)
        plugin = self._loader.load_plugin(
            plugin_dir,
            sandbox_disabled=sandbox_disabled,
            permissions_override=runtime_permissions,
            approved_capability_ids=self._get_approved_permissions(plugin_id),
            **({'apply_retirement': True} if db_plugin.is_builtin and manifest.get(RETIRED_CONTRACTS_KEY) else {}),
        )
        self._enforce_effective_manifest_approvals(
            plugin_id,
            plugin,
            sandbox_disabled=sandbox_disabled,
        )
        self._cache_runtime_capabilities(plugin_id, plugin.context.capability_set)
        # 与常规加载路径（load_plugin / 批量恢复）对称：按需加载的实例必须
        # 写回共享注册表，否则 API 层（路由 / context / get_plugin）读不到
        # 运行时对象，冷加载成功后仍会返回 404，且并发调用方因读不到
        # existing 会重复执行整轮加载。
        self._registry.register_plugin(plugin, plugin.context)
        self._clear_plugin_error(plugin_id)
        return plugin

    @_serialize_plugin_lifecycle
    def unload_plugin(self, plugin_id: str, enforce_dependents: bool = True):
        """卸载插件运行时并置为禁用状态。"""
        if enforce_dependents:
            self._assert_no_enabled_dependents(plugin_id)
        from src.apps.workers.execution import pause_plugin_workers
        with pause_plugin_workers(plugin_id):
            try:
                from src.apps.plugin.services.gateway.lifecycle import revoke_all_routes_for_plugin

                revoke_all_routes_for_plugin(plugin_id, reason='plugin_unloaded')
            except Exception as gw_exc:
                Log.warning(f"[PluginManager] 卸载插件 {plugin_id} 时撤销网关路由失败: {gw_exc}")
            self._unload_runtime_plugin(plugin_id)
            self._update_plugin_status(plugin_id, 'disabled')
        # 定义表可能被禁用链路的治理动作修改，清掉进程内同步缓存，
        # 保证下次启用时定义全量重同步。
        from src.apps.plugin.core.definitions import invalidate_manifest_sync_cache
        invalidate_manifest_sync_cache(plugin_id)
        self._register_dynamic_urls()

    def _unload_runtime_plugin(self, plugin_id: str) -> None:
        """仅清理当前宿主进程中的插件运行时，不修改数据库期望状态。"""
        info = self._loader.get_loaded_plugin(plugin_id)
        if info:
            info["ready"] = False
        sandbox_disabled = info.get('manifest', {}).get('disable_sandbox', False) if info else False
        plugin = self._registry.get_plugin(plugin_id)
        if plugin:
            if sandbox_disabled:
                try:
                    plugin.on_disable()
                except Exception as e:
                    Log.warning(f"[PluginManager] 插件 {plugin_id} 禁用时出错: {e}")
            else:
                try:
                    self._sandbox.execute_safe(
                        plugin_id,
                        plugin.on_disable,
                        permissions=plugin.context.permissions,
                        plugin_dir=plugin.context.plugin_dir,
                        sandbox_disabled=sandbox_disabled,
                    )
                except PluginExecutionError as exc:
                    Log.warning(f"[PluginManager] 插件 {plugin_id} 禁用 Hook 沙箱执行失败: {exc}")

        self._registry.unregister_plugin_screen_hooks(plugin_id)

        self._loader.unload_plugin(plugin_id, sandbox_disabled=sandbox_disabled)
        self._runtime_capabilities.pop(plugin_id, None)
        from src.apps.plugin.core.plugin_logging import close_plugin_logger

        close_plugin_logger(plugin_id)

    @_serialize_plugin_lifecycle
    def reload_plugin(
        self,
        plugin_id: str,
        confirm_sandbox_disable: bool = False,
        operation: str = 'reload',
    ) -> BasePlugin:
        """重新加载单个插件实例，可用于手动重载或热重载。"""
        from src.apps.workers.execution import pause_plugin_workers
        with pause_plugin_workers(plugin_id):
            return self._reload_idle_plugin(plugin_id, confirm_sandbox_disable, operation)

    def _reload_idle_plugin(self, plugin_id: str, confirm_sandbox_disable: bool, operation: str) -> BasePlugin:
        from src.apps.plugin.models import Plugin as PluginModel
        db_plugin = PluginModel.objects.filter(name=plugin_id).first()
        was_enabled = db_plugin and db_plugin.status == 'enabled'
        runtime_snapshot = self._snapshot_runtime_state()
        lifecycle_run = self._record_lifecycle_run(
            plugin_id,
            'pre_upgrade',
            'running',
            metadata={'operation': operation, 'was_enabled': bool(was_enabled)},
        )

        try:
            manifest_info = self._get_manifest_for_plugin(plugin_id)
            if not manifest_info:
                if self._loader.get_loaded_plugin(plugin_id):
                    self._unload_runtime_plugin(plugin_id)
                    return self.load_plugin(plugin_id, confirm_sandbox_disable=True)
                raise ValueError(f"插件 {plugin_id} 未找到")
            manifest, dir_name, _plugin_dir = manifest_info
            sandbox_disabled = manifest_disables_sandbox(manifest)
            db_plugin = self._sync_manifest_to_db(
                manifest, dir_name,
                sandbox_disabled=sandbox_disabled,
                is_builtin=self.is_builtin_plugin(dir_name),
            )

            if sandbox_disabled and not (confirm_sandbox_disable or db_plugin.sandbox_confirmed):
                raise SandboxNotConfirmedError(plugin_id)
            self._assert_dependencies_enabled(plugin_id, manifest.get('dependencies', []))
            self._ensure_required_dependencies_loaded(plugin_id, manifest.get('dependencies', []))
            self._assert_agreements_accepted(plugin_id, manifest)
            self._assert_permissions_approved(plugin_id, manifest)

            if self._registry.get_plugin(plugin_id) or self._loader.get_loaded_plugin(plugin_id):
                self._unload_runtime_plugin(plugin_id)

            plugin = self.load_plugin(plugin_id, confirm_sandbox_disable=confirm_sandbox_disable or db_plugin.sandbox_confirmed)
            if isinstance(plugin, dict):
                raise SandboxNotConfirmedError(plugin_id)
            if was_enabled:
                self.enable_plugin(plugin_id, confirm_sandbox_disable=True)
            self._finish_lifecycle_run(lifecycle_run, 'succeeded')
            self._record_lifecycle_run(
                plugin_id,
                'post_upgrade',
                'succeeded',
                metadata={'operation': operation, 'was_enabled': bool(was_enabled)},
            )
            return plugin
        except Exception as e:
            self._restore_runtime_state(runtime_snapshot)
            self._finish_lifecycle_run(
                lifecycle_run,
                'rolled_back',
                error_message=str(e),
                rollback_result={'runtime_snapshot_restored': True},
            )
            self._mark_plugin_error_by_id(plugin_id, str(e))
            raise

    @_serialize_plugin_lifecycle
    def enable_plugin(
        self,
        plugin_id: str,
        confirm_sandbox_disable: bool = False,
        enable_dependencies: bool = False,
        _restore_dependents: bool = True,
    ) -> None:
        """启用插件，并在成功后恢复运行时缺失的已启用依赖者。"""
        from src.apps.plugin.models import Plugin as PluginModel
        self._enabling_plugins.add(plugin_id)
        try:
            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if db_plugin and db_plugin.sandbox_disabled and not db_plugin.sandbox_confirmed:
                if not confirm_sandbox_disable:
                    raise SandboxNotConfirmedError(plugin_id)

            manifest_info = self._get_manifest_for_plugin(plugin_id)
            if manifest_info:
                manifest, dir_name, _plugin_dir = manifest_info
                db_plugin = self._sync_manifest_to_db(
                    manifest,
                    dir_name,
                    sandbox_disabled=manifest_disables_sandbox(manifest),
                    is_builtin=self.is_builtin_plugin(dir_name),
                )
                if manifest_disables_sandbox(manifest) and not (confirm_sandbox_disable or db_plugin.sandbox_confirmed):
                    raise SandboxNotConfirmedError(plugin_id)
            else:
                manifest = db_plugin.manifest if db_plugin else {}
            dependencies = manifest.get('dependencies', []) if manifest else []
            dependency_enable_plan = self._get_dependency_enable_plan(plugin_id, dependencies)
            if dependency_enable_plan and not enable_dependencies:
                raise PluginDependencyEnableConfirmationRequiredError(plugin_id, dependency_enable_plan)
            if enable_dependencies:
                self._assert_enable_plan_permissions_approved(
                    plugin_id,
                    dependency_enable_plan,
                )
                for dependency in dependency_enable_plan:
                    self.enable_plugin(
                        dependency['id'],
                        confirm_sandbox_disable=confirm_sandbox_disable,
                        enable_dependencies=True,
                    )
            self._assert_dependencies_enabled(plugin_id, dependencies)
            self._ensure_required_dependencies_loaded(plugin_id, dependencies)
            self._assert_agreements_accepted(plugin_id, manifest or {})

            plugin = self._registry.get_plugin(plugin_id)
            permissions = plugin.context.permissions if plugin else []
            if not permissions and db_plugin:
                permissions = db_plugin.permissions
            self._assert_permissions_approved(plugin_id, manifest or permissions)

            if plugin:
                # YAML 发现阶段刻意不导入插件代码，因此仅含 Hook 的设置/权限/审计
                # 动作不会出现在该快照中。重载后再启用必须以已加载的有效 manifest
                # 收尾，否则这些定义会被错误地停用。
                _sync_manifest_definitions_if_possible(
                    plugin_id,
                    plugin.context.manifest or manifest or {},
                )
                sandbox_disabled = plugin.context.sandbox_disabled
                if sandbox_disabled:
                    plugin.on_enable()
                    self._update_plugin_status(plugin_id, 'enabled')
                else:
                    self._sandbox.activate()
                    try:
                        self._sandbox.execute_safe(
                            plugin_id,
                            plugin.on_enable,
                            permissions=permissions,
                            plugin_dir=plugin.context.plugin_dir,
                            sandbox_disabled=sandbox_disabled,
                        )
                        self._update_plugin_status(plugin_id, 'enabled')
                    except PluginExecutionError as e:
                        self._mark_plugin_error(plugin_id, str(e))
                        raise
                    finally:
                        self._sandbox.deactivate()
            else:
                plugin = self.load_plugin(plugin_id, confirm_sandbox_disable=confirm_sandbox_disable)
                if isinstance(plugin, dict):
                    raise SandboxNotConfirmedError(plugin_id)
                sandbox_disabled = plugin.context.sandbox_disabled
                permissions = plugin.context.permissions
                if sandbox_disabled:
                    plugin.on_enable()
                    self._update_plugin_status(plugin_id, 'enabled')
                else:
                    self._sandbox.activate()
                    try:
                        self._sandbox.execute_safe(
                            plugin_id,
                            plugin.on_enable,
                            permissions=permissions,
                            plugin_dir=plugin.context.plugin_dir,
                            sandbox_disabled=sandbox_disabled,
                        )
                        self._update_plugin_status(plugin_id, 'enabled')
                    except PluginExecutionError as e:
                        self._mark_plugin_error(plugin_id, str(e))
                        raise
                    finally:
                        self._sandbox.deactivate()

            PluginModel.objects.filter(name=plugin_id).update(
                sandbox_confirmed=True,
                status='enabled',
            )
            self._clear_plugin_error(plugin_id)
            if manifest and manifest.get('gateway_services'):
                try:
                    from src.apps.plugin.services.gateway.lifecycle import reconcile_plugin_gateway_services

                    reconcile_plugin_gateway_services(plugin_id, manifest)
                except Exception as gw_exc:
                    Log.warning(f"[PluginManager] 启用插件 {plugin_id} 同步网关静态服务失败: {gw_exc}")
            if _restore_dependents:
                self._restore_enabled_dependents(
                    plugin_id,
                    confirm_sandbox_disable=confirm_sandbox_disable,
                )
            self._notify_nodes_plugin_sync(plugin_id)
            try:
                from src.apps.plugin.services.runtime_events import publish_plugin_updated

                publish_plugin_updated(plugin_id, reason="enabled")
            except Exception as exc:
                Log.debug(f"[PluginManager] 发布插件启用事件失败: {exc}")
        except (
            SandboxNotConfirmedError,
            PermissionNotApprovedError,
            PluginAgreementRequiredError,
            PluginDependencyEnableConfirmationRequiredError,
            PluginDependencyError,
        ) as e:
            self._set_runtime_error(plugin_id, str(e))
            raise
        except Exception as e:
            self._mark_plugin_error_by_id(plugin_id, str(e))
            raise
        finally:
            self._enabling_plugins.discard(plugin_id)

    @_serialize_plugin_lifecycle
    def disable_plugin(self, plugin_id: str):
        """禁用插件：先撤销网关入口与释放占用，再卸载运行时、停止托管子进程并通知节点。"""
        lifecycle_run = self._record_lifecycle_run(plugin_id, 'pre_disable', 'running')
        try:
            try:
                from src.apps.plugin.services.gateway.lifecycle import revoke_all_routes_for_plugin

                revoke_all_routes_for_plugin(plugin_id, reason='plugin_disabled')
            except Exception as gw_exc:
                Log.warning(f"[PluginManager] 禁用插件 {plugin_id} 时撤销网关路由失败: {gw_exc}")
            self.unload_plugin(plugin_id)
            try:
                from src.apps.core.host_process.services import HostProcessService

                HostProcessService().stop_all_for_plugin(plugin_id)
            except Exception as exc:
                Log.warning(f"[PluginManager] 插件 {plugin_id} 停止托管子进程失败: {exc}")
            self._notify_nodes_plugin_uninstall(plugin_id)
            try:
                from src.apps.plugin.services.runtime_events import publish_plugin_revoked

                publish_plugin_revoked(reason="plugin_disabled", plugin_id=plugin_id)
            except Exception as exc:
                Log.debug(f"[PluginManager] 发布插件禁用事件失败: {exc}")
            self._finish_lifecycle_run(lifecycle_run, 'succeeded')
            self._record_lifecycle_run(plugin_id, 'post_disable', 'succeeded')
        except Exception as exc:
            self._finish_lifecycle_run(lifecycle_run, 'failed', error_message=str(exc))
            raise

    def _notify_nodes_plugin_uninstall(self, plugin_id: str):
        """通知在线节点卸载已禁用插件的运行时。"""
        if not self._plugin_declares_node_bundle(plugin_id):
            return
        online_nodes = self._get_online_nodes()
        if not online_nodes:
            return
        for node_uuid in online_nodes:
            self._send_plugin_uninstall_to_node(str(node_uuid), plugin_id)

    @staticmethod
    def _manifest_declares_node_bundle(manifest: object) -> bool:
        """判断插件清单是否声明了可分发的节点运行时。"""
        if not isinstance(manifest, dict):
            return False
        node_bundle = manifest.get('node_bundle')
        if not isinstance(node_bundle, dict):
            return False
        bundle_path = node_bundle.get('path')
        return isinstance(bundle_path, str) and bool(bundle_path.strip())

    def _plugin_declares_node_bundle(self, plugin_id: str) -> bool:
        """从持久化清单判断插件是否拥有节点端 bundle。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel

            manifest = (
                PluginModel.objects.filter(name=plugin_id)
                .values_list('manifest', flat=True)
                .first()
            )
        except Exception as exc:
            Log.debug(f"[PluginManager] 读取插件 {plugin_id} 节点 bundle 声明失败（瞬时错误已吞掉，按无 bundle 处理）: {exc}")
            return False
        return self._manifest_declares_node_bundle(manifest)

    def _get_node_bundle_service(self) -> 'NodePluginBundleService':
        """返回延迟创建的 Panel 节点插件 bundle 服务。"""
        if self._node_bundle_service is None:
            from django.conf import settings
            from src.apps.plugin.core.node_bundle import NodePluginBundleService

            self._node_bundle_service = NodePluginBundleService(
                repository_root=Path(settings.BASE_DIR),
            )
        return self._node_bundle_service

    def _publish_node_plugin_bundle(self, plugin_id: str) -> dict[str, object] | None:
        """从 Panel 插件目录发布一个节点 bundle。"""
        manifest_info = self._get_manifest_for_plugin(plugin_id)
        if not manifest_info:
            return None
        manifest, _directory_name, plugin_dir = manifest_info
        return self._get_node_bundle_service().publish(
            plugin_id,
            manifest,
            plugin_root=Path(plugin_dir),
        )

    def _notify_nodes_plugin_sync(self, plugin_id: str) -> None:
        """插件启用后入队一次通用节点 bundle 分发任务。"""
        try:
            manifest_info = self._get_manifest_for_plugin(plugin_id)
            manifest = manifest_info[0] if manifest_info else {}
            if not manifest.get('node_bundle'):
                return
            node_uuids = tuple(str(node_uuid) for node_uuid in self._get_online_nodes())
            if node_uuids:
                self._enqueue_node_plugin_sync(plugin_id, node_uuids)
        except Exception as exc:
            Log.error(f"[PluginManager] 节点插件 {plugin_id} bundle 分发任务入队失败（节点不会收到 bundle）: {exc}")

    @staticmethod
    def _enqueue_node_plugin_sync(plugin_id: str, node_uuids: tuple[str, ...]) -> str:
        """把节点 bundle 构建与分发移出 API/握手执行路径。"""
        from src.apps.workers.task_queue import TaskQueue

        return TaskQueue.enqueue(
            'default',
            'plugin.node_bundle.sync',
            {
                'plugin_id': str(plugin_id),
                'node_uuids': list(dict.fromkeys(str(node_uuid) for node_uuid in node_uuids)),
            },
        )

    def _send_plugin_sync_to_node(self, node_uuid: str, payload: dict[str, object]) -> None:
        """通过强类型 PluginService.SyncBundle RPC 下发一个节点插件 bundle。"""
        res = default_plugin_rpc.sync_bundle(node_uuid, payload)
        self.handle_node_plugin_sync_result(
            plugin_id=str(res.get('plugin_id') or payload.get('plugin_id') or ''),
            node_uuid=node_uuid,
            version=str(res.get('version') or payload.get('version') or ''),
            ok=bool(res.get('ok')),
            changed=bool(res.get('changed', False)),
            error=str(res.get('error') or ''),
            request_id=str(res.get('request_id') or payload.get('sync_request_id') or ''),
        )

    def sync_enabled_node_plugins_for_node(self, node_uuid: str) -> None:
        """节点上线后为已启用插件入队补同步任务。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel

            plugin_ids = tuple(
                PluginModel.objects.filter(status='enabled')
                .order_by('name')
                .values_list('name', flat=True)
            )
        except Exception as exc:
            Log.error(f"[PluginManager] 读取需同步的节点插件列表失败: {exc}")
            return
        for plugin_id in plugin_ids:
            try:
                manifest_info = self._get_manifest_for_plugin(str(plugin_id))
                manifest = manifest_info[0] if manifest_info else {}
                if manifest.get('node_bundle'):
                    self._enqueue_node_plugin_sync(str(plugin_id), (str(node_uuid),))
            except Exception as exc:
                Log.error(f"[PluginManager] 向节点 {node_uuid} 入队插件 {plugin_id} 同步任务失败: {exc}")

    def perform_node_plugin_sync(
        self,
        *,
        plugin_id: str,
        node_uuids: tuple[str, ...],
    ) -> dict[str, object]:
        """在 Worker 中构建一次 bundle，并分发到全部目标节点。"""
        payload = self._publish_node_plugin_bundle(plugin_id)
        if payload is None:
            return {'published': False, 'sent_nodes': 0}
        sent_nodes = 0
        for node_uuid in dict.fromkeys(str(value) for value in node_uuids):
            try:
                self._send_plugin_sync_to_node(node_uuid, payload)
            except Exception as exc:
                from src.apps.core.realtime.gateway_client import GatewayRpcError
                from src.apps.workers.errors import RetryableTaskError

                if isinstance(exc, GatewayRpcError) and (
                    exc.code in {'NODE_OFFLINE', 'NODE_BACKPRESSURE_LIMIT_EXCEEDED'}
                    or exc.grpc_code in {4, 8, 13, 14}
                ):
                    raise RetryableTaskError(
                        f"节点 {node_uuid} 的插件通道暂不可用",
                        retry_after=10,
                    ) from exc
                raise
            sent_nodes += 1
        return {'published': True, 'sent_nodes': sent_nodes}

    def handle_node_plugin_sync_result(
        self,
        *,
        plugin_id: str,
        node_uuid: str,
        version: str,
        ok: bool,
        changed: bool,
        error: str = '',
        request_id: str = '',
    ) -> None:
        """记录节点 bundle 同步结果，不把节点局部失败写成全局插件状态。"""
        if ok:
            Log.info(
                f"[PluginManager] 节点插件同步成功: plugin={plugin_id}, version={version}, "
                f"node={node_uuid}, changed={changed}, request={request_id}"
            )
            return
        Log.warning(
            f"[PluginManager] 节点插件同步失败: plugin={plugin_id}, version={version}, "
            f"node={node_uuid}, request={request_id}, error={error}"
        )

    def _send_plugin_uninstall_to_node(self, node_uuid: str, plugin_id: str):
        """通知节点卸载指定插件的运行时。"""
        try:
            default_plugin_rpc.uninstall_bundle(node_uuid, plugin_id=plugin_id)
        except Exception as e:
            Log.warning(f"[PluginManager] 通知节点 {node_uuid} 卸载插件 {plugin_id} 失败: {e}")

    def sync_disabled_plugins_for_node(self, node_uuid: str):
        """节点上线时清理所有非启用插件的节点端运行时。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            disabled_plugin_ids = [
                plugin_id
                for plugin_id, manifest in PluginModel.objects.exclude(status='enabled')
                .values_list('name', 'manifest')
                if self._manifest_declares_node_bundle(manifest)
            ]
        except Exception as e:
            Log.warning(f"[PluginManager] 读取需清理插件列表失败: {e}")
            disabled_plugin_ids = []

        for plugin_id in disabled_plugin_ids:
            self._send_plugin_uninstall_to_node(node_uuid, plugin_id)

    async def handle_plugin_action(self, action: str, payload: dict, *,
                                   authenticated_node_uuid: str | None = None) -> Optional[dict]:
        """处理节点回传的插件动作：校验来源、方向与权限后在沙箱中执行。"""
        if not action.startswith('plugin:'):
            return None

        action_info = self._registry.get_node_action(action)
        if not action_info:
            Log.warning(f"[PluginManager] 未找到插件动作: {action}")
            return None

        plugin_id = action.split(':', 2)[1] if ':' in action else ''
        from src.apps.plugin.models import Plugin as PluginModel
        enabled = await database_sync_to_async(
            lambda: PluginModel.objects.filter(name=plugin_id, status='enabled').exists()
        )()
        if not enabled or self._registry.get_node_action(action) is not action_info:
            Log.warning(f"[PluginManager] 插件动作来自未启用插件: {action}")
            return {'error': '插件不可用'}

        handler = action_info['handler']
        if action_info.get('direction') not in {'node_to_panel', 'bidirectional'}:
            Log.warning(f"[PluginManager] 拒绝节点调用仅供 Panel 下发的插件动作: {action}")
            return {'error': '插件动作方向不允许'}
        if not callable(handler):
            Log.warning(f"[PluginManager] 插件节点回传动作缺少处理器: {action}")
            return {'error': '插件动作处理器不可用'}
        if int(action_info.get('protocol_version') or 0) >= 8 and authenticated_node_uuid is None:
            return {'error': '已认证节点来源是此协议的必要条件'}
        context = self._registry.get_context(plugin_id)
        permissions = context.permissions if context else []
        from src.apps.plugin.core.invocation import bind_authenticated_node_action
        from src.apps.plugin.core.crash_dump import (
            DUMP_ID_RE, SENSITIVE_OUTPUT_ERROR, bind_sensitive_output_diagnostics,
            sensitive_output_identity,
        )
        sensitive_identity = sensitive_output_identity(action, authenticated_node_uuid, payload)
        try:
            with bind_sensitive_output_diagnostics(sensitive_identity), bind_authenticated_node_action(authenticated_node_uuid, action):
                if context and context.sandbox_disabled:
                    if asyncio.iscoroutinefunction(handler):
                        result = await handler(payload)
                    else:
                        result = await database_sync_to_async(handler, thread_sensitive=False)(payload)
                else:
                    result = await self._sandbox.execute_safe_async(
                        plugin_id,
                        handler,
                        payload,
                        permissions=permissions,
                        plugin_dir=context.plugin_dir if context else None,
                        sandbox_disabled=False,
                    )
                return result
        except PluginExecutionError as e:
            if sensitive_identity is not None:
                detail = {"plugin_id": plugin_id, "action": action,
                          "error_type": type(e).__name__, "message": SENSITIVE_OUTPUT_ERROR}
                if isinstance(e.dump_id, str) and DUMP_ID_RE.fullmatch(e.dump_id):
                    detail["dump_id"] = e.dump_id
                return {"error": SENSITIVE_OUTPUT_ERROR, "error_detail": detail}
            detail = e.to_dict()
            detail['action'] = action
            return {
                'error': f"{e.error_type}: {e.message}",
                'error_detail': detail,
            }
        except Exception as e:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump_async

            dump_id = await capture_plugin_error_dump_async(
                plugin_id,
                e,
                context=PluginDumpContext(phase="plugin.node_action", callable_name=action,
                                          sensitive_output_identity=sensitive_identity),
            ) or ""
            error_type = type(e).__name__
            if sensitive_identity is not None:
                message = SENSITIVE_OUTPUT_ERROR
                Log.bind(plugin_id=plugin_id).error(
                    f"[PluginManager] 插件 {plugin_id} 动作 {action} 执行失败: {error_type}; {message}"
                )
            else:
                message = str(e)
                Log.bind(plugin_id=plugin_id).error(
                    f"[PluginManager] 插件 {plugin_id} 动作 {action} 执行失败: {type(e).__name__}: {message}\n{traceback.format_exc()}"
                )
            detail = {
                'plugin_id': plugin_id,
                'action': action,
                'error_type': error_type,
                'message': message,
            }
            if dump_id:
                detail['dump_id'] = dump_id
            return {
                'error': f"{error_type}: {message}",
                'error_detail': detail,
            }

    def get_plugin_info(self, plugin_id: str) -> Optional[Dict]:
        """返回已加载插件的完整信息字典，未加载时返回 None。"""
        loaded = self._loader.get_loaded_plugin(plugin_id)
        if not loaded:
            return None
        manifest = loaded['manifest']
        capability_set = self._runtime_capabilities.get(plugin_id)
        return {
            'id': manifest['id'],
            'name': manifest['name'],
            'version': manifest['version'],
            'author': manifest.get('author', ''),
            'description': manifest.get('description', ''),
            'icon': _normalize_icon(manifest.get('icon', {})),
            'permissions': get_manifest_permission_names(manifest),
            'permission_requirements': get_permission_requirement_details(manifest),
            'events': manifest.get('events', []),
            'node_actions': manifest.get('node_actions', []),
            'frontend': manifest.get('frontend', []),
            'config_entry': manifest.get('config_entry'),
            'dependencies': manifest.get('dependencies', []),
            'agreements': normalize_plugin_agreements(manifest.get('agreements', [])),
            'usage_guide': manifest.get('usage_guide') or manifest.get('usage'),
            'plugin_apis': manifest.get('plugin_apis', []),
            'plugin_hooks': manifest.get('plugin_hooks', []),
            'settings': manifest.get('settings', []),
            'permission_items': manifest.get('permission_items', manifest.get('permissions_defined', [])),
            'audit_actions': manifest.get('audit_actions', []),
            'sandbox_disabled': manifest_disables_sandbox(manifest),
            'runtime_capabilities': capability_set.to_summary() if capability_set else {},
        }

    def get_plugin_summary(self, plugin_id: str) -> Optional[Dict]:
        """返回已加载插件的精简摘要字典，未加载时返回 None。"""
        loaded = self._loader.get_loaded_plugin(plugin_id)
        if not loaded:
            return None
        manifest = loaded['manifest']
        return {
            'id': manifest['id'],
            'name': manifest['name'],
            'version': manifest['version'],
            'author': manifest.get('author', ''),
            'description': manifest.get('description', ''),
            'group': manifest.get('group', ''),
            'icon': _normalize_icon(manifest.get('icon', {})),
            'config_entry': manifest.get('config_entry'),
            'dependencies': manifest.get('dependencies', []),
            'sandbox_disabled': manifest_disables_sandbox(manifest),
        }

    def _build_db_plugin_info(self, db_plugin) -> Dict:
        """从数据库插件记录构建完整信息字典。"""
        manifest = db_plugin.manifest or {}
        return {
            'id': manifest.get('id', db_plugin.name),
            'name': manifest.get('name', db_plugin.name),
            'version': db_plugin.version,
            'author': db_plugin.author,
            'description': db_plugin.description,
            'group': manifest.get('group', ''),
            'icon': db_plugin.icon or _normalize_icon(manifest.get('icon', {})),
            'permissions': db_plugin.permissions,
            'approved_permissions': db_plugin.approved_permissions,
            'permission_requirements': get_permission_requirement_details(manifest),
            'events': manifest.get('events', []),
            'node_actions': manifest.get('node_actions', []),
            'frontend': manifest.get('frontend', []),
            'config_entry': manifest.get('config_entry'),
            'dependencies': manifest.get('dependencies', []),
            'agreements': normalize_plugin_agreements(manifest.get('agreements', [])),
            'accepted_agreements': db_plugin.accepted_agreements,
            'usage_guide': manifest.get('usage_guide') or manifest.get('usage'),
            'install_source': db_plugin.install_source,
            'plugin_apis': manifest.get('plugin_apis', []),
            'plugin_hooks': manifest.get('plugin_hooks', []),
            'settings': manifest.get('settings', []),
            'permission_items': manifest.get('permission_items', manifest.get('permissions_defined', [])),
            'audit_actions': manifest.get('audit_actions', []),
            'sandbox_disabled': db_plugin.sandbox_disabled,
            'sandbox_confirmed': db_plugin.sandbox_confirmed,
        }

    def _build_db_plugin_summary(self, db_plugin) -> Dict:
        """从数据库插件记录构建精简摘要字典。"""
        manifest = db_plugin.manifest or {}
        return {
            'id': manifest.get('id', db_plugin.name),
            'name': manifest.get('name', db_plugin.name),
            'version': db_plugin.version,
            'author': db_plugin.author,
            'description': db_plugin.description,
            'group': manifest.get('group', ''),
            'icon': db_plugin.icon or _normalize_icon(manifest.get('icon', {})),
            'config_entry': manifest.get('config_entry'),
            'dependencies': manifest.get('dependencies', []),
            'install_source': db_plugin.install_source,
            'sandbox_disabled': db_plugin.sandbox_disabled,
            'sandbox_confirmed': db_plugin.sandbox_confirmed,
        }

    def _decorate_runtime_status(self, info: Dict, db_plugin=None, lifecycle_context=None) -> Dict:
        """为插件信息补充运行时状态、期望状态与错误信息字段。"""
        plugin_id = info.get('id') or db_plugin.name
        # 分组归一：外置插件一律归入 custom 分组，内置插件保留 manifest 声明
        if db_plugin is not None and not db_plugin.is_builtin:
            info['group'] = 'custom'
        elif not info.get('group'):
            info['group'] = 'custom'
        desired_status = db_plugin.status if db_plugin else info.get('status', 'unknown')
        if desired_status == 'error':
            desired_status = 'disabled'
        last_error = db_plugin.error_message if db_plugin else info.get('error_message', '')
        is_loaded = bool(self._loader.get_loaded_plugin(plugin_id) or self._registry.get_plugin(plugin_id))
        runtime_error = self._runtime_errors.get(plugin_id) or ''

        display_status = desired_status
        runtime_status = 'loaded' if is_loaded else 'not_loaded'
        active_error = runtime_error

        if desired_status == 'enabled' and not is_loaded and not active_error:
            active_error = last_error or '插件期望为启用状态，但当前运行时未加载。请重新启用插件或查看服务日志。'

        if active_error:
            display_status = 'error'
            runtime_status = 'error'
        elif desired_status == 'disabled':
            runtime_status = 'disabled'
        elif desired_status == 'uninstalling':
            runtime_status = 'uninstalling'

        info.update({
            'status': display_status,
            'desired_status': desired_status,
            'runtime_status': runtime_status,
            'loaded': is_loaded,
            'error_message': active_error if display_status == 'error' else '',
            'runtime_error_message': runtime_error,
            'last_error_message': last_error,
        })
        self._decorate_lifecycle_info(info, db_plugin, lifecycle_context=lifecycle_context)
        return info

    def _decorate_lifecycle_info(self, info: Dict, db_plugin=None, lifecycle_context=None):
        """为插件信息补充生命周期字段（可否启停、依赖与依赖者）。"""
        plugin_id = info.get('id') or db_plugin.name
        desired_status = info.get('desired_status') or db_plugin.status
        installed_plugins = lifecycle_context.get('installed_plugins') if lifecycle_context else None
        dependencies = self._get_dependency_lifecycle_info(
            plugin_id,
            info.get('dependencies', []),
            installed_plugins=installed_plugins,
        )
        if lifecycle_context:
            enabled_dependents = lifecycle_context.get('enabled_dependents', {}).get(plugin_id, [])
        else:
            enabled_dependents = self._get_enabled_dependent_info(plugin_id)
        info['lifecycle'] = {
            'can_enable': desired_status != 'uninstalling' and not any(
                dependency['hard_blocking']
                for dependency in dependencies
            ),
            'can_disable': desired_status == 'enabled' and not enabled_dependents,
            'dependencies': dependencies,
            'enabled_dependents': enabled_dependents,
        }

    def _get_dependency_lifecycle_info(self, plugin_id: str, dependencies, installed_plugins=None) -> List[Dict]:
        """计算各依赖的安装、启用与阻塞状态，返回生命周期依赖信息列表。"""
        try:
            normalized = normalize_plugin_dependencies(plugin_id, dependencies or [])
        except ValueError as e:
            Log.debug(f"[PluginManager] 读取插件 {plugin_id} 依赖信息失败: {e}")
            return []
        if not normalized:
            return []

        if installed_plugins is None:
            from src.apps.plugin.models import Plugin as PluginModel
            installed_plugins = {
                plugin.name: plugin
                for plugin in PluginModel.objects.filter(name__in=[dep['id'] for dep in normalized])
            }
        result = []
        for dependency in normalized:
            dependency_id = dependency['id']
            db_dependency = installed_plugins.get(dependency_id)
            installed = db_dependency is not None
            enabled = installed and db_dependency.status == 'enabled'
            required_version = dependency.get('version', '')
            version_satisfied = bool(
                installed
                and (
                    not required_version
                    or _version_satisfies(db_dependency.version, required_version)
                )
            )
            optional = bool(dependency.get('optional'))
            requires_enable = bool(installed and version_satisfied and not enabled)
            hard_blocking = bool(
                not optional
                and (
                    not installed
                    or not version_satisfied
                    or (db_dependency and db_dependency.status == 'uninstalling')
                )
            )
            result.append({
                **dependency,
                'installed': installed,
                'enabled': enabled,
                'status': db_dependency.status if db_dependency else 'missing',
                'installed_version': db_dependency.version if db_dependency else '',
                'version_satisfied': version_satisfied,
                'blocking': not optional and (not enabled or not version_satisfied),
                'requires_enable': requires_enable,
                'auto_enable_available': bool(not optional and requires_enable and not hard_blocking),
                'hard_blocking': hard_blocking,
            })
        return result

    def _get_enabled_dependent_info(self, plugin_id: str) -> List[Dict]:
        """返回依赖当前插件的已启用插件列表。"""
        from src.apps.plugin.models import Plugin as PluginModel
        dependents = []
        for db_plugin in PluginModel.objects.filter(status='enabled').order_by('name'):
            if db_plugin.name == plugin_id:
                continue
            manifest = db_plugin.manifest or {}
            try:
                dependencies = normalize_plugin_dependencies(
                    manifest.get('id', db_plugin.name),
                    manifest.get('dependencies', []),
                )
            except ValueError:
                continue
            if any(not dep.get('optional') and dep.get('id') == plugin_id for dep in dependencies):
                dependents.append({
                    'id': db_plugin.name,
                    'name': manifest.get('name', db_plugin.name),
                    'version': db_plugin.version,
                    'status': db_plugin.status,
                })
        return dependents

    def _restore_enabled_dependents(
        self,
        plugin_id: str,
        *,
        confirm_sandbox_disable: bool,
    ) -> List[str]:
        """按依赖拓扑顺序恢复因当前插件不可用而未加载的已启用插件。

        数据库的 ``enabled`` 表示用户期望的状态，不代表运行时已经成功加载。
        因此当前插件恢复后，仅重试运行时缺失的必需依赖者；每个依赖者独立
        失败并保留自己的错误状态，不能影响已经成功启用的当前插件。
        """
        from src.apps.plugin.models import Plugin as PluginModel

        enabled_plugins = {
            db_plugin.name: db_plugin
            for db_plugin in PluginModel.objects.filter(status='enabled').only(
                'name',
                'directory_name',
                'manifest',
            ).order_by('name')
        }
        dependents_by_dependency: Dict[str, List[str]] = {}
        manifests: Dict[str, Dict] = {}
        for dependent_id, db_plugin in enabled_plugins.items():
            manifest = db_plugin.manifest or {'id': dependent_id}
            manifests[dependent_id] = manifest
            try:
                dependencies = normalize_plugin_dependencies(
                    manifest.get('id', dependent_id),
                    manifest.get('dependencies', []),
                )
            except ValueError as exc:
                Log.warning(f"[PluginManager] 跳过恢复插件 {dependent_id}，依赖声明无效: {exc}")
                continue
            for dependency in dependencies:
                if dependency.get('optional'):
                    continue
                dependents_by_dependency.setdefault(dependency['id'], []).append(dependent_id)

        for dependent_ids in dependents_by_dependency.values():
            dependent_ids.sort()

        pending_dependencies = [plugin_id]
        discovered_dependents: set[str] = set()
        while pending_dependencies:
            dependency_id = pending_dependencies.pop(0)
            for dependent_id in dependents_by_dependency.get(dependency_id, []):
                if dependent_id in discovered_dependents or dependent_id == plugin_id:
                    continue
                discovered_dependents.add(dependent_id)
                pending_dependencies.append(dependent_id)

        entries = [
            {
                'dir_name': enabled_plugins[dependent_id].directory_name,
                'manifest': manifests[dependent_id],
            }
            for dependent_id in discovered_dependents
        ]
        ordered_entries = self._order_plugin_entries_by_dependencies(entries)
        restored_plugin_ids: List[str] = []
        for entry in ordered_entries:
            dependent_id = entry['manifest'].get('id', entry['dir_name'])
            if self._registry.get_plugin(dependent_id):
                continue
            try:
                self.enable_plugin(
                    dependent_id,
                    confirm_sandbox_disable=confirm_sandbox_disable,
                    _restore_dependents=False,
                )
            except Exception as exc:
                Log.warning(
                    f"[PluginManager] 插件 {dependent_id} 的依赖已恢复，但自动重载失败: {exc}"
                )
                continue
            restored_plugin_ids.append(dependent_id)

        if restored_plugin_ids:
            Log.info(
                f"[PluginManager] 插件 {plugin_id} 已启用，自动恢复依赖插件: {', '.join(restored_plugin_ids)}"
            )
        return restored_plugin_ids

    def _build_lifecycle_context(self, db_plugins) -> Dict:
        """构建生命周期上下文：已安装插件与按依赖归组的已启用依赖者。"""
        enabled_dependents = {}
        for db_plugin in db_plugins.values():
            if db_plugin.status != 'enabled':
                continue
            manifest = db_plugin.manifest or {}
            try:
                dependencies = normalize_plugin_dependencies(
                    manifest.get('id', db_plugin.name),
                    manifest.get('dependencies', []),
                )
            except ValueError:
                continue
            for dependency in dependencies:
                dependency_id = dependency.get('id')
                if dependency.get('optional') or not dependency_id:
                    continue
                enabled_dependents.setdefault(dependency_id, []).append({
                    'id': db_plugin.name,
                    'name': manifest.get('name', db_plugin.name),
                    'version': db_plugin.version,
                    'status': db_plugin.status,
                })
        return {
            'installed_plugins': db_plugins,
            'enabled_dependents': enabled_dependents,
        }

    def _clear_runtime_error(self, plugin_id: str):
        """清除指定插件的运行时错误缓存。"""
        self._runtime_errors.pop(plugin_id, None)

    def _cache_runtime_capabilities(self, plugin_id: str, capability_set):
        """缓存插件运行时能力集（有界）。"""
        if plugin_id and capability_set is not None:
            _put_bounded(self._runtime_capabilities, plugin_id, capability_set, MAX_RUNTIME_CACHE_ENTRIES)

    def get_runtime_capability_set(self, plugin_id: str):
        """读取插件运行时能力集缓存，并刷新其访问顺序。"""
        capability_set = self._runtime_capabilities.get(plugin_id)
        if capability_set is not None:
            self._runtime_capabilities.move_to_end(plugin_id)
        return capability_set

    def _set_runtime_error(self, plugin_id: str, error_message: str):
        """记录插件运行时错误（截断后有界缓存）。"""
        if plugin_id:
            _put_bounded(
                self._runtime_errors,
                plugin_id,
                str(error_message or '')[:2000],
                MAX_RUNTIME_CACHE_ENTRIES,
            )

    def _clear_plugin_error(self, plugin_id: str):
        """清除插件的运行时与数据库错误信息。"""
        self._clear_runtime_error(plugin_id)
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            PluginModel.objects.filter(name=plugin_id).update(error_message='')
        except Exception as e:
            Log.warning(f"[PluginManager] 清理插件 {plugin_id} 错误信息失败: {e}")

    def refresh_plugin_records(self):
        """重新扫描插件目录并刷新数据库清单与错误状态。"""
        for plugin_dir, dir_name, is_builtin in self.discover_all_plugin_dirs():
            try:
                manifest = self._loader.load_manifest(plugin_dir)
                plugin_id = manifest.get('id', dir_name)
                self._clear_runtime_error(plugin_id)
                self._clear_runtime_error(dir_name)
                self._sync_manifest_to_db(
                    manifest,
                    dir_name,
                    sandbox_disabled=manifest_disables_sandbox(manifest),
                    is_builtin=is_builtin,
                )
            except Exception as e:
                Log.warning(f"[PluginManager] 刷新插件 {dir_name} 清单失败: {e}")
                self._mark_plugin_error(dir_name, str(e))

    def get_all_plugin_info(self, *, refresh: bool = False, summary: bool = False) -> List[Dict]:
        """返回全部插件信息列表，合并已加载运行时与数据库记录。"""
        if refresh:
            self.refresh_plugin_records()
        result = []
        seen = set()
        for plugin_id in self._loader.get_all_loaded_plugins():
            info = self.get_plugin_summary(plugin_id) if summary else self.get_plugin_info(plugin_id)
            if info:
                result.append(info)
                seen.add(plugin_id)
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            db_plugins = {
                plugin.name: plugin
                for plugin in PluginModel.objects.all().order_by('name')
            }
            lifecycle_context = self._build_lifecycle_context(db_plugins)
            decorated = []
            for info in result:
                db_plugin = db_plugins.get(info.get('id'))
                decorated.append(self._decorate_runtime_status(info, db_plugin, lifecycle_context=lifecycle_context))
            result = decorated
            for db_plugin in db_plugins.values():
                if db_plugin.name in seen:
                    continue
                result.append(self._decorate_runtime_status(
                    self._build_db_plugin_summary(db_plugin) if summary else self._build_db_plugin_info(db_plugin),
                    db_plugin,
                    lifecycle_context=lifecycle_context,
                ))
        except Exception as e:
            Log.warning(f"[PluginManager] 读取未加载插件信息失败: {e}")
        return result

    def get_plugin_detail_info(self, plugin_id: str) -> Optional[Dict]:
        """只读返回单个插件的运行状态和已同步清单。

        清单同步由启动、插件安装/启用/升级及显式列表刷新负责；详情轮询不应
        扫描其他插件、写数据库或触发生命周期状态变化。运行时恢复仍由协调器处理。
        """
        info = self.get_plugin_info(plugin_id)
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if not info and db_plugin:
                info = self._build_db_plugin_info(db_plugin)
            if info and db_plugin:
                info.update(self._build_db_plugin_info(db_plugin))
                info['menu_policy_issues'] = self._registry.get_menu_policy_issues().get(plugin_id) or []
                return self._decorate_runtime_status(info, db_plugin)
            if info:
                info['menu_policy_issues'] = self._registry.get_menu_policy_issues().get(plugin_id) or []
                return self._decorate_runtime_status(info)
        except Exception as e:
            Log.warning(f"[PluginManager] 读取插件 {plugin_id} 详情失败: {e}")
        return info

    def _sync_plugin_to_db(self, plugin: BasePlugin, sandbox_disabled: bool = False):
        """将已加载插件的清单与元数据同步到数据库。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            loaded_manifest = self._loader.get_loaded_plugin(plugin.plugin_id)['manifest']
            obj, created = PluginModel.objects.update_or_create(
                name=plugin.plugin_id,
                defaults={
                    'version': plugin.version,
                    'author': plugin.author,
                    'description': plugin.description,
                    'manifest': _json_safe_manifest(loaded_manifest),
                    'permissions': get_manifest_permission_names(
                        loaded_manifest
                    ),
                    'sandbox_disabled': sandbox_disabled,
                    'directory_name': self._loader.get_loaded_plugin(plugin.plugin_id)['dir'].split('/')[-1],
                    'is_builtin': self.is_builtin_plugin(
                        self._loader.get_loaded_plugin(plugin.plugin_id)['dir'].split('/')[-1]
                    ),
                }
            )
            if created:
                obj.status = 'disabled'
                obj.save(update_fields=['status'])
                Log.info(f"[PluginManager] 新插件 {plugin.plugin_id} 已安装，默认禁用，等待用户启用")
        except Exception as e:
                Log.warning(f"[PluginManager] 同步插件 {plugin.plugin_id} 到数据库失败: {e}")

    def _sync_manifest_to_db(
        self,
        manifest: Dict,
        dir_name: str,
        sandbox_disabled: bool = False,
        approved_permissions_override: List[str] = None,
        is_builtin: bool = False,
    ):
        """将插件清单幂等同步到数据库记录（创建或更新）。"""
        from src.apps.plugin.models import Plugin as PluginModel
        plugin_id = manifest['id']
        permissions = get_manifest_permission_names(manifest)
        approval_ids = get_manifest_approval_ids(manifest)
        stored_manifest = manifest
        existing_obj = PluginModel.objects.filter(name=plugin_id).first()
        if (
            manifest.get('api_version') == 2
            and 'database_models' not in manifest
            and existing_obj
            and isinstance(existing_obj.manifest, dict)
            and existing_obj.manifest.get('database_models')
        ):
            stored_manifest = dict(manifest)
            stored_manifest['database_models'] = existing_obj.manifest['database_models']
        if existing_obj is None:
            obj = PluginModel.objects.create(
                name=plugin_id,
                version=manifest.get('version', ''),
                author=manifest.get('author', ''),
                description=manifest.get('description', ''),
                manifest=_json_safe_manifest(stored_manifest),
                permissions=permissions,
                sandbox_disabled=sandbox_disabled,
                directory_name=dir_name,
                icon=_normalize_icon(manifest.get('icon', {})),
                is_builtin=is_builtin,
                status='disabled',
            )
        else:
            # 幂等同步：字段全等时跳过 UPDATE，避免重复加载路径的写放大。
            from src.apps.plugin.core.definitions import _write_if_changed

            _write_if_changed(existing_obj, {
                'version': manifest.get('version', ''),
                'author': manifest.get('author', ''),
                'description': manifest.get('description', ''),
                'manifest': _json_safe_manifest(stored_manifest),
                'permissions': permissions,
                'sandbox_disabled': sandbox_disabled,
                'directory_name': dir_name,
                'icon': _normalize_icon(manifest.get('icon', {})),
                'is_builtin': is_builtin,
            })
            obj = existing_obj
            update_fields = []
            if approved_permissions_override is not None:
                allowed = set(approval_ids).union(obj.approved_permissions or [])
                approved = list(dict.fromkeys(
                    permission for permission in approved_permissions_override
                    if permission in allowed
                ))
                if approved != (obj.approved_permissions or []):
                    obj.approved_permissions = approved
                    update_fields.append('approved_permissions')
            if obj.status == 'error':
                obj.status = 'disabled'
                update_fields.append('status')
            if _is_repaired_plugin_schema_error(obj.error_message):
                obj.error_message = ''
                update_fields.append('error_message')
            if update_fields:
                obj.save(update_fields=sorted(set(update_fields)))
            unapproved = self._get_unapproved_permissions_for_approved(manifest, obj.approved_permissions or [])
            if obj.status == 'enabled' and unapproved:
                self._disable_plugin_for_missing_required_permissions(plugin_id, unapproved)
                obj.refresh_from_db()
        # 磁盘 manifest 不含 Python Hook 声明的审计/权限项，只做 upsert、
        # 不收缩（deactivate_missing=False），否则会把 Hook 注册的定义置
        # inactive，与 loader 基于 effective manifest 的同步互相振荡。
        _sync_manifest_definitions_if_possible(plugin_id, manifest, deactivate_missing=False)
        return obj

    def _get_manifest_for_plugin(self, plugin_id: str):
        """按插件 id 在全部插件根中查找并返回 ``(manifest, 目录名, 目录路径)``。"""
        for plugin_dir, dir_name, _is_builtin in self.discover_all_plugin_dirs():
            manifest = self._loader.load_manifest(plugin_dir)
            if manifest.get('id') == plugin_id:
                return manifest, dir_name, plugin_dir
        return None

    def _enforce_effective_manifest_approvals(
        self,
        plugin_id: str,
        plugin: BasePlugin,
        *,
        sandbox_disabled: bool,
    ) -> None:
        """当 Python Hook 声明引入未审批的 v2 授权时，拒绝放行（fail closed）。

        已禁用插件从 YAML 发现而不导入后端代码；用户触发的加载可能把模块内
        的 Hook 声明合并进有效 manifest。此处把该有效声明持久化供审批界面使用，
        但在每一项结构化能力被显式审批前，绝不保持运行时处于已加载状态。
        """
        try:
            self._assert_effective_manifest_approvals(plugin_id, plugin.context.manifest or {})
        except PermissionNotApprovedError:
            self._loader.unload_plugin(plugin_id, sandbox_disabled=sandbox_disabled)
            raise

    def _assert_effective_manifest_approvals(self, plugin_id: str, effective_manifest: dict) -> None:
        """校验有效 manifest 的结构化能力均已审批，否则持久化并抛出未审批错误。"""
        declared = get_declared_capability_approval_ids(effective_manifest)
        required = {item["permission"] for item in get_permissions_requiring_approval(effective_manifest)}
        approved = set(self._get_approved_permissions(plugin_id))
        # 可选的声明能力在未显式审批前仍被运行时授权集拒绝；它们不会禁用普通使用。
        unapproved = [identifier for identifier in declared if identifier in required and identifier not in approved]
        if not unapproved:
            return

        from src.apps.plugin.models import Plugin as PluginModel

        PluginModel.objects.filter(name=plugin_id).update(
            manifest=_json_safe_manifest(effective_manifest),
            permissions=get_manifest_permission_names(effective_manifest),
        )
        raise PermissionNotApprovedError(
            plugin_id,
            unapproved,
            get_permission_requirement_details(effective_manifest, unapproved),
        )

    def _get_approved_permissions(self, plugin_id: str) -> List[str]:
        """返回插件已审批的权限列表。"""
        from src.apps.plugin.models import Plugin as PluginModel
        db_plugin = PluginModel.objects.filter(name=plugin_id).first()
        return list(db_plugin.approved_permissions if db_plugin else [])

    def _get_effective_permissions(self, plugin_id: str, manifest_or_permissions) -> List[str]:
        """结合已审批权限计算插件的有效权限列表。"""
        return get_effective_permission_names(
            manifest_or_permissions,
            approved_permissions=self._get_approved_permissions(plugin_id),
        )

    def sync_runtime_permissions(self, plugin_id: str) -> List[str]:
        """同步插件运行时上下文的有效权限与能力集。"""
        context = self._registry.get_context(plugin_id)
        if not context:
            return []
        manifest = self._get_stored_manifest(plugin_id, context.permissions)
        permissions = self._get_effective_permissions(plugin_id, manifest)
        context._permissions = tuple(permissions)
        capability_set = build_runtime_capability_set(
            plugin_id,
            manifest,
            permissions,
            approved_capability_ids=self._get_approved_permissions(plugin_id),
        )
        context._capability_set = capability_set
        self._cache_runtime_capabilities(plugin_id, capability_set)
        return permissions

    def _get_unapproved_permissions(self, plugin_id: str, manifest_or_permissions) -> List[str]:
        """返回插件尚未审批的必要权限列表。"""
        return self._get_unapproved_permissions_for_approved(
            manifest_or_permissions,
            self._get_approved_permissions(plugin_id),
        )

    def _get_unapproved_permissions_for_approved(self, manifest_or_permissions, approved_permissions: List[str]) -> List[str]:
        """基于给定已审批权限，返回仍需审批的必要权限。"""
        approved = set(approved_permissions or [])
        required = get_permissions_requiring_approval(manifest_or_permissions or [])
        return [
            item['permission']
            for item in required
            if item['permission'] not in approved
        ]

    def _disable_plugin_for_missing_required_permissions(self, plugin_id: str, unapproved: List[str]):
        """因缺少必要权限而自动卸载运行时并禁用插件。"""
        permissions = ', '.join(unapproved)
        error_message = f"插件必要权限未审批，已自动禁用: {permissions}"
        try:
            if self._loader.get_loaded_plugin(plugin_id) or self._registry.get_plugin(plugin_id):
                self.unload_plugin(plugin_id, enforce_dependents=False)
            else:
                self._event_bus.unsubscribe_all(plugin_id)
                self._registry.unregister_plugin_screen_hooks(plugin_id)
                self._registry.unregister_plugin(plugin_id)
                self._register_dynamic_urls()
        except Exception as e:
            Log.warning(f"[PluginManager] 插件 {plugin_id} 因缺少必要权限自动卸载运行时失败: {e}")
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            PluginModel.objects.filter(name=plugin_id).update(
                status='disabled',
                error_message=error_message[:2000],
            )
            self._clear_runtime_error(plugin_id)
        except Exception as e:
            Log.error(f"[PluginManager] 插件 {plugin_id} 因缺少必要权限自动禁用失败: {e}")
        try:
            self._notify_nodes_plugin_uninstall(plugin_id)
            try:
                from src.apps.plugin.services.runtime_events import publish_plugin_revoked

                publish_plugin_revoked(reason="plugin_disabled", plugin_id=plugin_id)
            except Exception as exc:
                Log.debug(f"[PluginManager] 发布插件禁用事件失败: {exc}")
        except Exception as e:
            Log.warning(f"[PluginManager] 通知节点卸载缺权限插件 {plugin_id} 失败: {e}")

    def _get_permission_upgrade_info(self, plugin_id: str, manifest: Dict) -> Dict:
        """计算插件升级所需的权限审批信息。"""
        current_manifest = self._get_stored_manifest(plugin_id)
        current_required = {
            item['permission']
            for item in get_permissions_requiring_approval(current_manifest)
        }
        remote_required = [
            item['permission']
            for item in get_permissions_requiring_approval(manifest)
        ]
        approved = set(self._get_approved_permissions(plugin_id))
        new_required = [
            permission
            for permission in remote_required
            if permission not in current_required
        ]
        unapproved = [
            permission
            for permission in remote_required
            if permission not in approved
        ]
        return {
            'requires_permission_approval': bool(unapproved),
            'new_required_permissions': new_required,
            'unapproved_permissions': unapproved,
            'permission_details': get_permission_requirement_details(manifest, unapproved),
        }

    def _prepare_upgrade_approved_permissions(
        self,
        plugin_id: str,
        manifest: Dict,
        approved_permissions: List[str] = None,
    ) -> List[str]:
        """校验并合并升级后插件的已审批权限，确保无未审批项。"""
        declared = set(get_manifest_approval_ids(manifest))
        existing_approved = self._get_approved_permissions(plugin_id)
        submitted = []
        for permission in approved_permissions or []:
            if isinstance(permission, str) and permission not in submitted:
                submitted.append(permission)
        invalid = [
            permission
            for permission in submitted
            if permission not in declared and permission not in existing_approved
        ]
        if invalid:
            raise ValueError(f"只能审批升级后插件已声明的权限: {', '.join(invalid)}")
        merged = list(dict.fromkeys(existing_approved + [
            permission
            for permission in submitted
            if permission in declared
        ]))
        unapproved = self._get_unapproved_permissions_for_approved(manifest, merged)
        if unapproved:
            raise PermissionNotApprovedError(
                plugin_id,
                unapproved,
                get_permission_requirement_details(manifest, unapproved),
            )
        return merged

    def _assert_permissions_approved(self, plugin_id: str, manifest_or_permissions):
        """断言插件必要权限均已审批，否则抛出未审批错误。"""
        unapproved = self._get_unapproved_permissions(plugin_id, manifest_or_permissions)
        if unapproved:
            manifest = (
                manifest_or_permissions
                if isinstance(manifest_or_permissions, dict)
                else self._get_stored_manifest(plugin_id, manifest_or_permissions)
            )
            raise PermissionNotApprovedError(
                plugin_id,
                unapproved,
                get_permission_requirement_details(manifest, unapproved),
            )

    def _get_accepted_agreements(self, plugin_id: str) -> Dict:
        """返回插件已接受的协议映射，读取失败时返回空字典。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if db_plugin and isinstance(db_plugin.accepted_agreements, dict):
                return db_plugin.accepted_agreements
        except Exception as exc:
            Log.debug(f"[PluginManager] 读取插件 {plugin_id} 已接受协议失败: {exc}")
        return {}

    def _get_unaccepted_agreements(self, plugin_id: str, manifest: Dict) -> List[Dict]:
        """返回插件尚未接受的必要协议列表。"""
        agreements = normalize_plugin_agreements((manifest or {}).get('agreements', []))
        accepted = self._get_accepted_agreements(plugin_id)
        return [
            agreement
            for agreement in agreements
            if agreement.get('required') is not False
            and accepted.get(agreement['id']) != agreement.get('version', '1')
        ]

    def _assert_agreements_accepted(self, plugin_id: str, manifest: Dict):
        """断言插件必要协议均已接受，否则抛出待同意错误。"""
        unaccepted = self._get_unaccepted_agreements(plugin_id, manifest or {})
        if unaccepted:
            raise PluginAgreementRequiredError(
                plugin_id,
                unaccepted,
                (manifest or {}).get('usage_guide') or (manifest or {}).get('usage'),
            )

    def accept_agreements(self, plugin_id: str, agreement_ids: List[str]) -> Dict:
        """记录插件协议的接受状态并返回结果。"""
        from src.apps.plugin.models import Plugin as PluginModel

        db_plugin = PluginModel.objects.filter(name=plugin_id).first()
        if not db_plugin:
            raise ValueError(f"插件 {plugin_id} 未找到")

        manifest = db_plugin.manifest or {}
        agreements = {
            agreement['id']: agreement
            for agreement in normalize_plugin_agreements(manifest.get('agreements', []))
        }
        invalid = [
            agreement_id
            for agreement_id in agreement_ids
            if agreement_id not in agreements
        ]
        if invalid:
            raise ValueError(f"无效的插件协议: {', '.join(invalid)}")

        accepted = db_plugin.accepted_agreements if isinstance(db_plugin.accepted_agreements, dict) else {}
        for agreement_id in agreement_ids:
            accepted[agreement_id] = agreements[agreement_id].get('version', '1')
        db_plugin.accepted_agreements = accepted
        db_plugin.save(update_fields=['accepted_agreements'])
        return {
            'plugin_id': plugin_id,
            'accepted_agreements': accepted,
            'required_agreements': list(agreements.values()),
        }

    def _get_stored_manifest(self, plugin_id: str, permissions: List[str] = None) -> Dict:
        """读取数据库已存储的插件清单，失败时按空清单降级。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if db_plugin and db_plugin.manifest:
                return db_plugin.manifest
        except Exception as exc:
            Log.debug(f"[PluginManager] 读取插件 {plugin_id} 已存储清单失败（瞬时错误已吞掉，按空清单降级）: {exc}")
        return {'permissions': permissions or []}

    def _get_dependency_enable_plan(self, plugin_id: str, dependencies) -> List[Dict]:
        """递归计算启用插件所需连带启用的依赖计划。"""
        from src.apps.plugin.models import Plugin as PluginModel

        installed_plugins = {
            plugin.name: plugin
            for plugin in PluginModel.objects.all().only('name', 'version', 'status', 'manifest')
        }
        planned = []
        planned_ids = set()
        visiting = {plugin_id}

        def visit(owner_id: str, owner_dependencies):
            """递归访问依赖，收集需连带启用的计划并检测循环依赖。"""
            normalized = normalize_plugin_dependencies(owner_id, owner_dependencies or [])
            required = [dep for dep in normalized if not dep.get('optional')]
            if not required:
                return

            hard_errors = []
            for dependency in required:
                dependency_id = dependency['id']
                db_dependency = installed_plugins.get(dependency_id)
                if not db_dependency:
                    hard_errors.append(dependency_id)
                    continue
                requirement = dependency.get('version', '')
                if requirement and not _version_satisfies(db_dependency.version, requirement):
                    hard_errors.append(f"{dependency_id} ({requirement})")
                    continue
                if db_dependency.status == 'uninstalling':
                    hard_errors.append(f"{dependency_id} (uninstalling)")
                    continue
                if dependency_id in visiting:
                    raise PluginDependencyError(plugin_id, [f"{dependency_id} (循环依赖)"])

                visiting.add(dependency_id)
                dependency_manifest = db_dependency.manifest or {}
                visit(dependency_id, dependency_manifest.get('dependencies', []))
                visiting.remove(dependency_id)

                if db_dependency.status != 'enabled' and dependency_id not in planned_ids:
                    lifecycle = self._get_dependency_lifecycle_info(
                        owner_id,
                        [dependency],
                        installed_plugins=installed_plugins,
                    )[0]
                    lifecycle['name'] = dependency_manifest.get('name', dependency_id)
                    planned.append(lifecycle)
                    planned_ids.add(dependency_id)
            if hard_errors:
                raise PluginDependencyError(plugin_id, hard_errors)

        visit(plugin_id, dependencies)
        return planned

    def _build_permission_approval_groups(self, plugin_ids: List[str]) -> List[Dict]:
        """为给定插件构建权限审批分组信息。"""
        from src.apps.plugin.models import Plugin as PluginModel

        plugins = {
            plugin.name: plugin
            for plugin in PluginModel.objects.filter(name__in=plugin_ids)
        }
        approvals = []
        for plugin_id in plugin_ids:
            db_plugin = plugins.get(plugin_id)
            if not db_plugin:
                continue
            manifest = db_plugin.manifest or {'permissions': db_plugin.permissions or []}
            permission_details = get_permission_requirement_details(manifest)
            if not permission_details:
                continue
            approved_permissions = list(db_plugin.approved_permissions or [])
            approvals.append({
                'plugin_id': plugin_id,
                'plugin_name': manifest.get('name', plugin_id),
                'approved_permissions': approved_permissions,
                'unapproved_permissions': self._get_unapproved_permissions_for_approved(
                    manifest,
                    approved_permissions,
                ),
                'permission_details': permission_details,
            })
        return approvals

    def _assert_enable_plan_permissions_approved(
        self,
        plugin_id: str,
        dependency_enable_plan: List[Dict],
    ):
        """断言依赖启用计划中的权限均已审批。"""
        plugin_ids = [item['id'] for item in dependency_enable_plan]
        if plugin_id not in plugin_ids:
            plugin_ids.append(plugin_id)
        approvals = self._build_permission_approval_groups(plugin_ids)
        unapproved = [
            permission
            for approval in approvals
            for permission in approval['unapproved_permissions']
        ]
        if unapproved:
            raise PermissionNotApprovedError(
                plugin_id,
                list(dict.fromkeys(unapproved)),
                [
                    detail
                    for approval in approvals
                    for detail in approval['permission_details']
                ],
                permission_approvals=approvals,
            )

    def _assert_dependencies_enabled(self, plugin_id: str, dependencies):
        """断言插件的必要依赖均已启用且版本满足。"""
        normalized = normalize_plugin_dependencies(plugin_id, dependencies or [])
        required = [
            dep
            for dep in normalized
            if not dep.get('optional')
        ]
        if not required:
            return

        from src.apps.plugin.models import Plugin as PluginModel
        enabled_plugins = {
            plugin.name: plugin
            for plugin in PluginModel.objects.filter(
                name__in=[dep['id'] for dep in required],
                status='enabled',
            )
        }
        missing_or_disabled = []
        for dep in required:
            dep_id = dep['id']
            db_plugin = enabled_plugins.get(dep_id)
            if not db_plugin:
                missing_or_disabled.append(dep_id)
                continue
            requirement = dep.get('version')
            if requirement and not _version_satisfies(db_plugin.version, requirement):
                missing_or_disabled.append(f"{dep_id} ({requirement})")
        if missing_or_disabled:
            raise PluginDependencyError(plugin_id, missing_or_disabled)

    def _ensure_required_dependencies_loaded(self, plugin_id: str, dependencies):
        """按需加载必要依赖的运行时。"""
        for dep in normalize_plugin_dependencies(plugin_id, dependencies or []):
            if dep.get('optional'):
                continue
            dep_id = dep['id']
            if not self._registry.get_plugin(dep_id):
                self.load_plugin(dep_id, confirm_sandbox_disable=True)

    def _assert_no_enabled_dependents(self, plugin_id: str):
        """断言没有已启用插件依赖当前插件，否则抛出依赖错误。"""
        from src.apps.plugin.models import Plugin as PluginModel
        dependents = []
        for db_plugin in PluginModel.objects.filter(status='enabled'):
            if db_plugin.name == plugin_id:
                continue
            manifest = db_plugin.manifest or {}
            try:
                dependencies = normalize_plugin_dependencies(
                    manifest.get('id', db_plugin.name),
                    manifest.get('dependencies', []),
                )
            except ValueError:
                continue
            if any(not dep.get('optional') and dep.get('id') == plugin_id for dep in dependencies):
                dependents.append(db_plugin.name)
        if dependents:
            raise PluginDependencyError(
                plugin_id,
                dependents,
                f"插件 {plugin_id} 正被以下已启用插件依赖: {', '.join(dependents)}",
            )

    def _order_plugin_entries_by_dependencies(self, entries: List[Dict]) -> List[Dict]:
        """按依赖拓扑排序插件条目，检测循环依赖。"""
        by_id = {
            entry['manifest'].get('id', entry['dir_name']): entry
            for entry in entries
        }
        ordered = []
        temporary = set()
        permanent = set()

        def visit(plugin_id: str):
            """深度优先访问插件，按依赖顺序收集条目并检测循环依赖。"""
            if plugin_id in permanent:
                return
            if plugin_id in temporary:
                raise PluginDependencyError(plugin_id, ['循环依赖'])
            temporary.add(plugin_id)
            entry = by_id[plugin_id]
            for dep in normalize_plugin_dependencies(plugin_id, entry['manifest'].get('dependencies', [])):
                dep_id = dep['id']
                if dep_id in by_id:
                    visit(dep_id)
            temporary.remove(plugin_id)
            permanent.add(plugin_id)
            ordered.append(entry)

        for plugin_id in sorted(by_id):
            visit(plugin_id)
        return ordered

    def _update_plugin_status(self, plugin_id: str, status: str, error_message: str = ''):
        """更新插件数据库状态并同步运行时错误缓存。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            PluginModel.objects.filter(name=plugin_id).update(
                status=status,
                error_message=error_message,
            )
            if error_message:
                self._set_runtime_error(plugin_id, error_message)
            else:
                self._clear_runtime_error(plugin_id)
            self.registry.invalidate_enabled_plugins_cache()
        except Exception as e:
            Log.error(f"[PluginManager] 更新插件 {plugin_id} 状态失败: {e}")

    def _mark_plugin_error(self, dir_name: str, error_message: str):
        """按目录名或 id 标记插件错误状态（必要时创建记录）。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            from django.db.models import Q
            updated = PluginModel.objects.filter(
                Q(directory_name=dir_name) | Q(name=dir_name)
            ).update(
                error_message=error_message[:2000],
            )
            self._set_runtime_error(dir_name, error_message)
            if not updated:
                PluginModel.objects.create(
                    name=dir_name,
                    version='',
                    directory_name=dir_name,
                    manifest={},
                    status='disabled',
                    error_message=error_message[:2000],
                )
        except Exception as exc:
            Log.error(f"[PluginManager] 标记插件 {dir_name} 错误状态失败: {exc}")

    def _mark_plugin_error_by_id(self, plugin_id: str, error_message: str):
        """按插件 id 标记错误状态。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            PluginModel.objects.filter(name=plugin_id).update(
                error_message=error_message[:2000],
            )
            self._set_runtime_error(plugin_id, error_message)
        except Exception as exc:
            Log.error(f"[PluginManager] 标记插件 {plugin_id} 错误状态失败: {exc}")

    @staticmethod
    def _publish_load_failed_event(plugin_id: str, error: Exception | str) -> None:
        """发布插件加载失败域事件，供消息中心向超管派发错误级别告警。"""
        try:
            import sys
            import uuid
            from datetime import datetime, timezone
            from src.apps.core.contracts.events import DomainEvent
            from src.apps.core.events.bus import default_event_bus

            process_role = "panel"
            for arg in sys.argv[1:]:
                if arg in ("run_worker", "run_scheduler", "runserver"):
                    process_role = arg
                    break
            if isinstance(error, PermissionNotApprovedError):
                reason = "permission_not_approved"
            elif isinstance(error, PluginAgreementRequiredError):
                reason = "agreement_required"
            elif isinstance(error, PluginDependencyError):
                reason = "dependency_unavailable"
            else:
                reason = "load_error"
            default_event_bus.publish(DomainEvent(
                event_id=str(uuid.uuid4()),
                event_type="plugin.load_failed",
                occurred_at=datetime.now(timezone.utc),
                actor=None,
                payload={
                    "plugin_id": str(plugin_id),
                    "reason": reason,
                    "process": process_role,
                },
                aggregate_type="plugin",
                aggregate_id=str(plugin_id),
            ))
        except Exception as exc:
            Log.warning(f"[PluginManager] 发布插件加载失败告警事件失败（忽略）: {exc}")

    def _register_dynamic_urls(self):
        """刷新 Django URL 缓存以应用插件动态路由。"""
        try:
            from django.urls import clear_url_caches
            clear_url_caches()
            from django.urls import get_resolver
            get_resolver()._urlconf_module = None
        except Exception as exc:
            Log.warning(f"[PluginManager] 刷新插件动态 URL 缓存失败: {exc}")

    def _snapshot_runtime_state(self):
        """快照当前进程内插件运行时状态，供回滚使用。"""
        return {
            'loaded_plugins': dict(self._loader._loaded_plugins),
            'plugins': dict(self._registry._plugins),
            'contexts': dict(self._registry._plugin_contexts),
            'node_actions': {
                plugin_id: dict(actions)
                for plugin_id, actions in self._registry._node_actions.items()
            },
            'api_routes': {
                plugin_id: list(routes)
                for plugin_id, routes in self._registry._api_routes.items()
            },
            'frontend_components': {
                plugin_id: list(components)
                for plugin_id, components in self._registry._frontend_components.items()
            },
            'config_entries': {
                plugin_id: dict(entry)
                for plugin_id, entry in self._registry._config_entries.items()
            },
            'plugin_dependencies': {
                plugin_id: list(dependencies)
                for plugin_id, dependencies in self._registry._plugin_dependencies.items()
            },
            'plugin_apis': {
                plugin_id: dict(apis)
                for plugin_id, apis in self._registry._plugin_apis.items()
            },
            'plugin_hooks': {
                plugin_id: dict(hooks)
                for plugin_id, hooks in self._registry._plugin_hooks.items()
            },
            'subscribers': {
                event_name: list(subscribers)
                for event_name, subscribers in self._event_bus._subscribers.items()
            },
        }

    def _restore_runtime_state(self, snapshot):
        """从快照恢复进程内插件运行时状态。"""
        from collections import defaultdict

        self._loader._loaded_plugins = dict(snapshot['loaded_plugins'])
        self._registry._plugins = dict(snapshot['plugins'])
        self._registry._plugin_contexts = dict(snapshot['contexts'])
        self._registry._node_actions = {
            plugin_id: dict(actions)
            for plugin_id, actions in snapshot['node_actions'].items()
        }
        self._registry._api_routes = {
            plugin_id: list(routes)
            for plugin_id, routes in snapshot['api_routes'].items()
        }
        self._registry._frontend_components = {
            plugin_id: list(components)
            for plugin_id, components in snapshot['frontend_components'].items()
        }
        self._registry._config_entries = {
            plugin_id: dict(entry)
            for plugin_id, entry in snapshot.get('config_entries', {}).items()
        }
        self._registry._plugin_dependencies = {
            plugin_id: list(dependencies)
            for plugin_id, dependencies in snapshot.get('plugin_dependencies', {}).items()
        }
        self._registry._plugin_apis = {
            plugin_id: dict(apis)
            for plugin_id, apis in snapshot.get('plugin_apis', {}).items()
        }
        self._registry._plugin_hooks = {
            plugin_id: dict(hooks)
            for plugin_id, hooks in snapshot.get('plugin_hooks', {}).items()
        }
        self._event_bus._subscribers = defaultdict(list, {
            event_name: list(subscribers)
            for event_name, subscribers in snapshot['subscribers'].items()
        })

    def _plugin_dir_digest(self, plugin_dir: str) -> str:
        """计算插件目录内容摘要（排除常见非源码目录）。"""
        if not plugin_dir or not os.path.isdir(plugin_dir):
            return ''
        digest = hashlib.sha256()
        excluded_dirs = {'.git', '__pycache__', 'node_modules', '.venv', 'venv', 'data'}
        for root, dirs, files in os.walk(plugin_dir):
            dirs[:] = sorted(item for item in dirs if item not in excluded_dirs)
            for filename in sorted(files):
                path = os.path.join(root, filename)
                rel = os.path.relpath(path, plugin_dir).replace(os.sep, '/')
                digest.update(rel.encode('utf-8'))
                try:
                    with open(path, 'rb') as fh:
                        for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                            digest.update(chunk)
                except OSError:
                    continue
        return digest.hexdigest()

    def _frontend_asset_index(self, plugin_dir: str, manifest: Dict) -> Dict:
        """构建插件前端资源索引（相对路径到 sha256 与大小）。"""
        frontend_root = 'frontend'
        frontend_cfg = (manifest or {}).get('frontend')
        if isinstance(frontend_cfg, dict):
            frontend_root = str(frontend_cfg.get('root') or frontend_root)
        frontend_dir = os.path.join(plugin_dir, frontend_root)
        if not os.path.isdir(frontend_dir):
            return {}
        allowed_ext = {'.js', '.mjs', '.css', '.map', '.vue', '.ts', '.json'}
        assets = {}
        for root, dirs, files in os.walk(frontend_dir):
            dirs[:] = sorted(item for item in dirs if item not in {'node_modules', 'dist', '.vite'})
            for filename in sorted(files):
                path = os.path.join(root, filename)
                _, ext = os.path.splitext(filename)
                if ext.lower() not in allowed_ext:
                    continue
                rel = os.path.relpath(path, frontend_dir).replace(os.sep, '/')
                try:
                    assets[rel] = {
                        'sha256': self._file_sha256(path),
                        'size': os.path.getsize(path),
                    }
                except OSError:
                    continue
        return assets

    @staticmethod
    def _file_sha256(path: str) -> str:
        """计算单个文件的 SHA-256 摘要。"""
        digest = hashlib.sha256()
        with open(path, 'rb') as fh:
            for chunk in iter(lambda: fh.read(1024 * 1024), b''):
                digest.update(chunk)
        return digest.hexdigest()

    def _create_install_snapshot(
        self,
        plugin_id: str,
        *,
        manifest: Dict | None = None,
        package_hash: str = '',
        rollback_path: str = '',
        schema_version: int = 0,
    ):
        """创建插件安装快照，作为回滚证据。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            from src.apps.plugin.services.install_snapshots import create_install_snapshot

            if str(rollback_path or '').startswith("runtime-snapshot:"):
                return None
            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if not db_plugin:
                return None
            snapshot_manifest = manifest or db_plugin.manifest or {}
            plugin_dir, _is_builtin = self.resolve_plugin_dir(db_plugin.directory_name or plugin_id)
            if not package_hash:
                package_hash = self._plugin_dir_digest(plugin_dir)
            return create_install_snapshot(
                plugin_id=db_plugin.pk,
                version=db_plugin.version or snapshot_manifest.get('version', ''),
                manifest=_json_safe_manifest(snapshot_manifest),
                permissions=list(db_plugin.permissions or get_manifest_permission_names(snapshot_manifest)),
                frontend_assets=self._frontend_asset_index(plugin_dir, snapshot_manifest),
                package_hash=package_hash,
                schema_version=int(schema_version or 0),
                rollback_path=str(rollback_path or '')[:500],
            )
        except Exception as exc:
            Log.error(f"[PluginManager] 创建插件 {plugin_id} 安装快照失败（回滚证据丢失）: {exc}")
            return None

    def _record_build_artifact(
        self,
        plugin_id: str,
        *,
        package_hash: str,
        signature_verified: bool = False,
        sbom: Dict | None = None,
        build_metadata: Dict | None = None,
        source_map_index: Dict | None = None,
    ):
        """记录插件构建产物（签名、SBOM、构建元数据）。"""
        if not package_hash:
            return None
        try:
            from src.apps.plugin.models import Plugin as PluginModel, PluginBuildArtifact

            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if not db_plugin:
                return None
            artifact, _ = PluginBuildArtifact.objects.update_or_create(
                plugin=db_plugin,
                package_hash=package_hash,
                defaults={
                    'signature_verified': bool(signature_verified),
                    'sbom': sbom or {},
                    'build_metadata': build_metadata or {},
                    'source_map_index': source_map_index or {},
                },
            )
            return artifact
        except Exception as exc:
            Log.error(f"[PluginManager] 记录插件 {plugin_id} 构建产物失败（回滚/审计证据丢失）: {exc}")
            return None

    def _record_lifecycle_run(
        self,
        plugin_id: str,
        lifecycle: str,
        status: str,
        *,
        idempotency_key: str = '',
        metadata: Dict | None = None,
        error_message: str = '',
        rollback_result: Dict | None = None,
    ):
        """记录或更新插件生命周期运行记录（支持幂等键）。"""
        try:
            from django.utils import timezone
            from src.apps.plugin.models import Plugin as PluginModel, PluginLifecycleRun

            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if not db_plugin:
                return None
            safe_metadata = self._json_safe_payload(metadata or {})
            safe_rollback_result = self._json_safe_payload(rollback_result or {})
            now = timezone.now()
            payload = {
                'status': status,
                'metadata': safe_metadata,
                'error_message': str(error_message or '')[:2000],
                'rollback_result': safe_rollback_result,
            }
            if status == 'running':
                payload['started_at'] = now
            if status in {'succeeded', 'failed', 'rolled_back'}:
                payload['finished_at'] = now
            if idempotency_key:
                run, created = PluginLifecycleRun.objects.get_or_create(
                    plugin=db_plugin,
                    lifecycle=str(lifecycle or ''),
                    idempotency_key=str(idempotency_key or '')[:128],
                    defaults=payload,
                )
                if not created:
                    run.status = payload['status']
                    run.metadata = payload['metadata']
                    run.error_message = payload['error_message']
                    run.rollback_result = payload['rollback_result']
                    if 'started_at' in payload:
                        run.started_at = payload['started_at']
                    if 'finished_at' in payload:
                        run.finished_at = payload['finished_at']
                    run.save(update_fields=list(payload))
                self._record_lifecycle_history(
                    plugin_id,
                    lifecycle,
                    status,
                    run=run,
                    idempotency_key=idempotency_key,
                    metadata=safe_metadata,
                    error_message=error_message,
                    rollback_result=safe_rollback_result,
                )
                return run
            run = PluginLifecycleRun.objects.create(
                plugin=db_plugin,
                lifecycle=str(lifecycle or ''),
                idempotency_key='',
                **payload,
            )
            self._record_lifecycle_history(
                plugin_id,
                lifecycle,
                status,
                run=run,
                metadata=safe_metadata,
                error_message=error_message,
                rollback_result=safe_rollback_result,
            )
            return run
        except Exception as exc:
            Log.error(f"[PluginManager] 记录插件 {plugin_id} 生命周期 {lifecycle} 失败（恢复逻辑丢失）: {exc}")
            return None

    def _json_safe_payload(self, value):
        """将值转换为 JSON 安全结构，失败时返回空字典。"""
        try:
            return json.loads(json.dumps(value, ensure_ascii=False, default=str))
        except Exception:
            return {}

    def _record_lifecycle_history(
        self,
        plugin_id: str,
        lifecycle: str,
        status: str,
        *,
        run=None,
        idempotency_key: str = '',
        metadata: Dict | None = None,
        error_message: str = '',
        rollback_result: Dict | None = None,
    ):
        """归档插件生命周期历史记录。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel, PluginLifecycleHistory

            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            started_at = run.started_at if run is not None else None
            finished_at = run.finished_at if run is not None else None
            safe_metadata = self._json_safe_payload(metadata or {})
            safe_rollback_result = self._json_safe_payload(rollback_result or {})
            PluginLifecycleHistory.objects.create(
                run_id=run.id if run is not None else None,
                plugin_uuid=db_plugin.id if db_plugin else None,
                plugin_name=str(plugin_id or ''),
                plugin_version=(db_plugin.version if db_plugin else '') or '',
                lifecycle=str(lifecycle or ''),
                status=str(status or 'pending'),
                idempotency_key=str(idempotency_key or run.idempotency_key or '')[:128],
                started_at=started_at,
                finished_at=finished_at,
                error_message=str(error_message or '')[:2000],
                rollback_result=safe_rollback_result,
                metadata=safe_metadata,
            )
        except Exception as exc:
            Log.error(f"[PluginManager] 归档插件 {plugin_id} 生命周期 {lifecycle} 失败（恢复逻辑丢失）: {exc}")
            return None

    def _finish_lifecycle_run(
        self,
        run,
        status: str,
        *,
        error_message: str = '',
        rollback_result: Dict | None = None,
    ):
        """完成生命周期运行记录并归档历史。"""
        if run is None:
            return None
        try:
            from django.utils import timezone

            run.status = status
            run.error_message = str(error_message or '')[:2000]
            run.rollback_result = self._json_safe_payload(rollback_result or {})
            run.finished_at = timezone.now()
            run.save(update_fields=['status', 'error_message', 'rollback_result', 'finished_at', 'updated_at'])
            self._record_lifecycle_history(
                run.plugin.name,
                run.lifecycle,
                status,
                run=run,
                idempotency_key=run.idempotency_key,
                metadata=run.metadata,
                error_message=run.error_message,
                rollback_result=run.rollback_result,
            )
            return run
        except Exception as exc:
            Log.error(f"[PluginManager] 更新插件生命周期记录失败（恢复逻辑丢失）: {exc}")
            return None

    def _confirm_sandbox_on_startup(self, plugin_id: str):
        """启动时自动确认插件的沙箱禁用状态。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            PluginModel.objects.filter(name=plugin_id).update(sandbox_confirmed=True)
            Log.info(f"[PluginManager] 插件 {plugin_id} 禁用沙箱保护（启动时自动确认）")
        except Exception as e:
            Log.warning(f"[PluginManager] 更新插件 {plugin_id} 沙箱确认状态失败: {e}")

    def install_package(self, plugin_id: str, package_name: str) -> dict:
        """为插件虚拟环境安装包（校验权限）。"""
        plugin = self._registry.get_plugin(plugin_id)
        if not plugin:
            raise ValueError(f"插件 {plugin_id} 未加载")
        if not plugin.context.has_permission('package.install') and not plugin.context.has_permission('package.manage'):
            raise PermissionError(f"插件 {plugin_id} 没有 package.install 或 package.manage 权限")

        plugin_dir = plugin.context.plugin_dir
        ok, msg = plugin_venv_manager.install_package(plugin_dir, package_name)
        return {'success': ok, 'message': msg, 'package': package_name}

    def uninstall_package(self, plugin_id: str, package_name: str) -> dict:
        """从插件虚拟环境卸载包（校验权限）。"""
        plugin = self._registry.get_plugin(plugin_id)
        if not plugin:
            raise ValueError(f"插件 {plugin_id} 未加载")
        if not plugin.context.has_permission('package.manage'):
            raise PermissionError(f"插件 {plugin_id} 没有 package.manage 权限")

        plugin_dir = plugin.context.plugin_dir
        ok, msg = plugin_venv_manager.uninstall_package(plugin_dir, package_name)
        return {'success': ok, 'message': msg, 'package': package_name}

    def list_packages(self, plugin_id: str) -> list:
        """列出插件虚拟环境已安装的包。"""
        plugin = self._registry.get_plugin(plugin_id)
        if not plugin:
            raise ValueError(f"插件 {plugin_id} 未加载")

        plugin_dir = plugin.context.plugin_dir
        return plugin_venv_manager.list_installed_packages(plugin_dir)

    def destroy_venv(self, plugin_id: str):
        """销毁插件虚拟环境并从路径移除。"""
        plugin = self._registry.get_plugin(plugin_id)
        if not plugin:
            info = self._loader.get_loaded_plugin(plugin_id)
            if info:
                plugin_dir = info.get('dir', '')
            else:
                return
        else:
            plugin_dir = plugin.context.plugin_dir

        plugin_venv_manager.remove_from_path(plugin_id, plugin_dir)
        plugin_venv_manager.destroy_venv(plugin_dir)

    def _get_git_head(self, repo_dir: str) -> str:
        """读取 Git 仓库当前 HEAD 提交哈希。"""
        result = subprocess.run(
            ['git', '-C', repo_dir, 'rev-parse', 'HEAD'],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if result.returncode != 0:
            raise ValueError(f"读取 Git 提交失败: {result.stderr.strip()}")
        return result.stdout.strip()

    def _build_git_install_source(self, git_url: str, branch: str = None, commit: str = '') -> Dict:
        """构造 Git 安装来源描述字典。"""
        return {
            'type': 'git',
            'url': git_url,
            'branch': branch or '',
            'commit': commit,
        }

    def get_git_source(self, plugin_id: str) -> Dict:
        """读取插件的 Git 安装来源（公开入口，供 API 层提交后台任务）。"""
        return self._get_git_source(plugin_id)

    def _get_git_source(self, plugin_id: str) -> Dict:
        """读取并校验插件的 Git 安装来源，非 Git 安装时抛出。"""
        from src.apps.plugin.models import Plugin as PluginModel

        db_plugin = PluginModel.objects.filter(name=plugin_id).first()
        if not db_plugin:
            raise ValueError(f"插件 {plugin_id} 未找到")
        source = db_plugin.install_source or {}
        if source.get('type') != 'git' or not source.get('url'):
            raise ValueError(f"插件 {plugin_id} 不是通过 Git 安装的")
        return source

    def check_git_update(self, plugin_id: str) -> Dict:
        """检查插件 Git 来源是否有更新，返回版本与权限审批信息。"""
        source = self._get_git_source(plugin_id)
        tmpdir = tempfile.mkdtemp(prefix='plugin_git_check_')
        try:
            clone_cmd = ['git', 'clone', '--depth', '1']
            if source.get('branch'):
                clone_cmd.extend(['--branch', source['branch']])
            repo_dir = os.path.join(tmpdir, 'repo')
            clone_cmd.extend([source['url'], repo_dir])
            result = subprocess.run(clone_cmd, capture_output=True, text=True, timeout=120)
            if result.returncode != 0:
                raise ValueError(f"Git clone 失败: {result.stderr.strip()}")

            plugin_subdir = self._find_plugin_directory(repo_dir)
            if not plugin_subdir:
                raise ValueError('仓库中未找到 plugin.yaml 文件')
            manifest = self._loader.load_manifest(plugin_subdir)
            if manifest.get('id') != plugin_id:
                raise ValueError(f"Git 仓库插件 ID 不匹配: {manifest.get('id')} != {plugin_id}")
            remote_commit = self._get_git_head(repo_dir)
            current_commit = source.get('commit') or ''
            permission_info = self._get_permission_upgrade_info(plugin_id, manifest)
            return {
                'plugin_id': plugin_id,
                'has_update': bool(remote_commit and remote_commit != current_commit),
                'current_commit': current_commit,
                'remote_commit': remote_commit,
                'current_version': self._get_stored_manifest(plugin_id).get('version', ''),
                'remote_version': manifest.get('version', ''),
                'manifest': manifest,
                'source': source,
                **permission_info,
            }
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def upgrade_from_git(
        self,
        plugin_id: str,
        confirm_sandbox_disable: bool = False,
        approved_permissions: List[str] = None,
    ) -> Dict:
        """从插件的 Git 来源升级重装。"""
        source = self._get_git_source(plugin_id)
        return self.install_from_git(
            source['url'],
            branch=source.get('branch') or None,
            confirm_sandbox_disable=confirm_sandbox_disable,
            expected_plugin_id=plugin_id,
            approved_permissions=approved_permissions,
        )

    def install_from_upload(self, uploaded_file, confirm_sandbox_disable: bool = False) -> dict:
        """从上传的压缩包安装插件（安全解压与校验）。"""
        filename = uploaded_file.name
        if not (filename.endswith('.zip') or filename.endswith('.tar.gz') or filename.endswith('.tgz')):
            raise ValueError('只支持 .zip、.tar.gz、.tgz 格式的压缩包')

        plugins_dir = self.get_plugins_dir()
        os.makedirs(plugins_dir, exist_ok=True)

        tmpdir = tempfile.mkdtemp(prefix='plugin_upload_')
        lifecycle_run = None
        try:
            archive_path = os.path.join(tmpdir, filename)
            with open(archive_path, 'wb+') as dest:
                for chunk in uploaded_file.chunks():
                    dest.write(chunk)
            archive_hash = self._file_sha256(archive_path)

            extract_dir = os.path.join(tmpdir, 'extracted')
            os.makedirs(extract_dir)

            if filename.endswith('.zip'):
                with zipfile.ZipFile(archive_path, 'r') as zf:
                    self._safe_extract_zip(zf, extract_dir)
            else:
                with tarfile.open(archive_path, 'r:gz') as tf:
                    self._safe_extract_tar(tf, extract_dir)

            plugin_subdir = self._find_plugin_directory(extract_dir)
            if not plugin_subdir:
                raise ValueError('压缩包中未找到 plugin.yaml 文件')
            self._assert_no_symlinks_or_special_files(plugin_subdir)
            self._assert_no_hidden_runtime_downloads(plugin_subdir)
            validate_package_data(plugin_subdir)

            manifest = self._loader.load_manifest(plugin_subdir)
            plugin_id = manifest['id']
            sandbox_disabled = manifest_disables_sandbox(manifest)

            # 内置同名守卫先于目录存在性检查，避免内置冲突场景给出误导性错误信息
            self._assert_external_install_target(plugin_id)
            dest_dir = os.path.join(plugins_dir, plugin_id)
            if os.path.exists(dest_dir):
                raise ValueError(f'插件 {plugin_id} 已存在，请先删除旧版本')

            if sandbox_disabled and not confirm_sandbox_disable:
                return {'status': 'sandbox_not_confirmed', 'manifest': manifest}

            self._sync_manifest_to_db(manifest, plugin_id, sandbox_disabled=sandbox_disabled, is_builtin=False)
            lifecycle_run = self._record_lifecycle_run(
                plugin_id,
                'pre_install',
                'running',
                metadata={'source': 'upload', 'filename': filename},
            )

            try:
                shutil.move(plugin_subdir, dest_dir)
            except Exception:
                self._finish_lifecycle_run(
                    lifecycle_run,
                    'rolled_back',
                    error_message=traceback.format_exc(),
                    rollback_result={'runtime_loaded': False, 'filesystem_moved': False},
                )
                raise

            try:
                uid = _get_first_super_admin_user()
                if uid:
                    from src.apps.plugin.models import Plugin as PluginModel
                    PluginModel.objects.filter(name=plugin_id).update(installed_by=uid)
            except Exception as exc:
                Log.error(f"[PluginManager] 记录插件 {plugin_id} 压缩包安装用户失败（安装审计记录丢失）: {exc}")

            self._create_install_snapshot(plugin_id, manifest=manifest, package_hash=archive_hash)
            from src.apps.plugin.core.frontend_builder import build_plugin_frontend
            from src.apps.plugin.services.frontend_build_tasks import persist_frontend_build_status

            packaged_dist = os.path.join(dest_dir, "frontend", "dist")
            if os.path.isdir(packaged_dist):
                shutil.rmtree(packaged_dist)
            frontend_build_result = build_plugin_frontend(dest_dir, plugin_id=plugin_id)
            frontend_build_record = persist_frontend_build_status(plugin_id, frontend_build_result)
            self._record_build_artifact(
                plugin_id,
                package_hash=archive_hash,
                signature_verified=False,
                sbom={'source': 'upload', 'filename': filename},
                build_metadata={
                    'package_format': manifest.get('package_format', 1),
                    'sdk_version': manifest.get('sdk_version', ''),
                    'frontend_build': frontend_build_record,
                },
            )
            self._finish_lifecycle_run(lifecycle_run, 'succeeded')
            self._record_lifecycle_run(plugin_id, 'post_install', 'succeeded', metadata={'source': 'upload', 'frontend_build': frontend_build_record})
            Log.success(f"[PluginManager] 插件 {plugin_id} 从压缩包安装成功")
            return {
                'status': 'success',
                'plugin_id': plugin_id,
                'manifest': manifest,
                'frontend_build': frontend_build_record,
            }
        except Exception as exc:
            if lifecycle_run is not None and lifecycle_run.status == 'running':
                self._finish_lifecycle_run(lifecycle_run, 'failed', error_message=str(exc))
            raise
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def _validate_git_source(self, git_url: str, branch: str | None) -> tuple[str, str | None]:
        """校验 Git 仓库地址与分支，返回归一化后的 (git_url, branch)。

        校验是纯计算（出站目标解析固定 + 参数格式），可在 HTTP 请求路径同步执行；
        真正的 ``git clone`` 与安装必须走后台任务。

        Args:
            git_url: 用户提交的仓库地址。
            branch: 可选分支名。

        Returns:
            归一化后的仓库地址与分支。

        Raises:
            ValueError: 地址或分支非法，或 DNS 解析失败时抛出。
        """
        git_url = str(git_url or '').strip()
        if not re.match(r'^(https?://|git@)', git_url) or any(ch.isspace() or ord(ch) < 0x20 for ch in git_url):
            raise ValueError('无效的 Git 仓库地址')
        # 出站目标解析与固定（防 DNS rebinding；IP 归属不做限制）
        from src.apps.core.validation.network_rules import (
            SSRFBlockedError,
            assert_outbound_host,
            resolve_outbound_url,
        )
        try:
            if git_url.startswith(('http://', 'https://')):
                resolve_outbound_url(git_url)
            else:
                ssh_match = re.match(r'^git@([A-Za-z0-9][A-Za-z0-9.-]{0,252}):[^\s-]+', git_url)
                if not ssh_match:
                    raise ValueError('无效的 Git SSH 仓库地址')
                assert_outbound_host(ssh_match.group(1))
        except SSRFBlockedError as exc:
            raise ValueError(f'Git 仓库地址不安全: {exc}') from exc

        if branch is not None:
            branch = str(branch).strip()
            if branch and (branch.startswith('-') or not re.fullmatch(r'[A-Za-z0-9._/\-]{1,128}', branch)):
                raise ValueError('无效的 Git 分支名称')
        return git_url, branch

    def install_from_git(
        self,
        git_url: str,
        branch: str = None,
        confirm_sandbox_disable: bool = False,
        expected_plugin_id: str = None,
        approved_permissions: List[str] = None,
    ) -> dict:
        """同步执行 Git 安装（内部实现，仅供后台任务调用）。

        HTTP 入口必须使用 :meth:`start_git_install`，避免在请求路径内执行
        最长 120 秒的 ``git clone``。
        """
        git_url, branch = self._validate_git_source(git_url, branch)

        plugins_dir = self.get_plugins_dir()
        os.makedirs(plugins_dir, exist_ok=True)

        repo_name = git_url.rstrip('/').split('/')[-1]
        if repo_name.endswith('.git'):
            repo_name = repo_name[:-4]

        tmpdir = tempfile.mkdtemp(prefix='.plugin_git_', dir=plugins_dir)
        lifecycle_run = None
        try:
            clone_cmd = ['git', 'clone', '--depth', '1']
            if branch:
                clone_cmd.extend(['--branch', branch])
            repo_dir = os.path.join(tmpdir, 'repo')
            clone_cmd.extend(['--', git_url, repo_dir])

            result = subprocess.run(clone_cmd, capture_output=True, text=True, timeout=120)
            if result.returncode != 0:
                Log.warning(f"[PluginManager] Git clone 失败 url={git_url}: {result.stderr.strip()[:300]}")
                raise ValueError('Git clone 失败，请检查仓库地址、分支及访问凭据')
            commit = self._get_git_head(repo_dir)

            plugin_subdir = self._find_plugin_directory(repo_dir)
            if not plugin_subdir:
                raise ValueError('仓库中未找到 plugin.yaml 文件')

            manifest = self._loader.load_manifest(plugin_subdir)
            plugin_id = manifest['id']
            source_hash = self._plugin_dir_digest(plugin_subdir)
            if expected_plugin_id and plugin_id != expected_plugin_id:
                raise ValueError(f"Git 仓库插件 ID 不匹配: {plugin_id} != {expected_plugin_id}")
            validate_package_data(plugin_subdir)
            self._assert_external_install_target(plugin_id)
            sandbox_disabled = manifest_disables_sandbox(manifest)

            dest_dir = os.path.join(plugins_dir, plugin_id)
            staging_dir = os.path.join(tmpdir, '__staging__', plugin_id)

            if sandbox_disabled and not confirm_sandbox_disable:
                return {'status': 'sandbox_not_confirmed', 'manifest': manifest}

            from src.apps.plugin.models import Plugin as PluginModel
            existing_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if os.path.exists(dest_dir) and not existing_plugin:
                raise ValueError(f'插件 {plugin_id} 目录已存在，但数据库中没有对应插件记录')
            approved_permissions_override = None
            if existing_plugin:
                approved_permissions_override = self._prepare_upgrade_approved_permissions(
                    plugin_id,
                    manifest,
                    approved_permissions=approved_permissions,
                )
                migrate_plugin_data(dest_dir, plugin_id)
                self._create_install_snapshot(plugin_id, rollback_path=dest_dir)

            os.makedirs(os.path.dirname(staging_dir), exist_ok=True)
            self._assert_no_symlinks_or_special_files(plugin_subdir)
            self._assert_no_hidden_runtime_downloads(plugin_subdir)
            shutil.copytree(plugin_subdir, staging_dir, symlinks=False)

            # 在独立 staging 目录预编译前端并校验完整性：
            # - 升级场景若编译失败，直接拒绝发布新版本，原前后端完整保留、绝不混用新旧资源；
            # - 首次安装场景若编译失败，允许记录插件但标记前端不可用并保存失败原因。
            from src.apps.plugin.core.frontend_builder import build_plugin_frontend
            from src.apps.plugin.services.frontend_build_tasks import persist_frontend_build_status
            from src.apps.plugin.services.runtime_events import publish_plugin_updated

            packaged_dist = os.path.join(staging_dir, "frontend", "dist")
            if os.path.isdir(packaged_dist):
                shutil.rmtree(packaged_dist)
            staging_build_result = build_plugin_frontend(staging_dir, plugin_id=plugin_id)
            if existing_plugin and staging_build_result.has_frontend and not staging_build_result.ok:
                raise ValueError(f"插件 {plugin_id} 前端预编译失败，已拒绝升级并保留原版本: {staging_build_result.error}")

            self._sync_manifest_to_db(
                manifest,
                plugin_id,
                sandbox_disabled=sandbox_disabled,
                approved_permissions_override=approved_permissions_override,
                is_builtin=False,
            )
            lifecycle_name = 'pre_upgrade' if existing_plugin else 'pre_install'
            lifecycle_run = self._record_lifecycle_run(
                plugin_id,
                lifecycle_name,
                'running',
                metadata={'source': 'git', 'commit': commit, 'branch': branch or '', 'url': git_url},
            )

            backup_dir = None
            try:
                if os.path.exists(dest_dir):
                    backup_dir = os.path.join(tmpdir, '__backup__', plugin_id)
                    os.makedirs(os.path.dirname(backup_dir), exist_ok=True)
                    os.replace(dest_dir, backup_dir)
                try:
                    os.replace(staging_dir, dest_dir)
                except Exception:
                    if backup_dir and os.path.exists(backup_dir) and not os.path.exists(dest_dir):
                        os.replace(backup_dir, dest_dir)
                    raise
                if existing_plugin and existing_plugin.status == 'enabled':
                    self.reload_plugin(
                        plugin_id,
                        confirm_sandbox_disable=confirm_sandbox_disable or bool(existing_plugin.sandbox_confirmed),
                    )
            except Exception:
                if backup_dir and os.path.exists(backup_dir):
                    if os.path.exists(dest_dir):
                        os.replace(dest_dir, staging_dir)
                    os.replace(backup_dir, dest_dir)
                if existing_plugin:
                    self._sync_manifest_to_db(
                        existing_plugin.manifest, plugin_id,
                        sandbox_disabled=existing_plugin.sandbox_disabled,
                        approved_permissions_override=existing_plugin.approved_permissions,
                        is_builtin=False,
                    )
                self._finish_lifecycle_run(
                    lifecycle_run,
                    'rolled_back',
                    error_message=traceback.format_exc(),
                    rollback_result={
                        'runtime_loaded': bool(existing_plugin and existing_plugin.status == 'enabled'),
                        'filesystem_backup_restored': bool(backup_dir),
                    },
                )
                raise

            try:
                uid = _get_first_super_admin_user()
                if uid:
                    from src.apps.plugin.models import Plugin as PluginModel
                    PluginModel.objects.filter(name=plugin_id).update(
                        installed_by=uid,
                        install_source=self._build_git_install_source(git_url, branch, commit),
                    )
            except Exception as exc:
                Log.error(f"[PluginManager] 记录插件 {plugin_id} Git 安装用户失败（安装审计记录丢失）: {exc}")

            self._create_install_snapshot(plugin_id, manifest=manifest, package_hash=source_hash)
            frontend_build_record = persist_frontend_build_status(plugin_id, staging_build_result)
            self._record_build_artifact(
                plugin_id,
                package_hash=source_hash,
                signature_verified=False,
                sbom={'source': 'git', 'commit': commit},
                build_metadata={
                    'package_format': manifest.get('package_format', 1),
                    'sdk_version': manifest.get('sdk_version', ''),
                    'host_source': 'git',
                    'branch': branch or '',
                    'frontend_build': frontend_build_record,
                },
            )
            if staging_build_result.ok:
                try:
                    publish_plugin_updated(
                        plugin_id,
                        version=str(manifest.get('version') or ''),
                        build_hash=staging_build_result.build_hash,
                        reason='upgraded' if existing_plugin else 'installed',
                    )
                except Exception as exc:
                    Log.debug(f"[PluginManager] 发布插件更新事件失败: {exc}")
            self._finish_lifecycle_run(lifecycle_run, 'succeeded')
            self._record_lifecycle_run(
                plugin_id,
                'post_upgrade' if existing_plugin else 'post_install',
                'succeeded',
                metadata={'source': 'git', 'commit': commit, 'frontend_build': frontend_build_record},
            )
            Log.success(f"[PluginManager] 插件 {plugin_id} 从 Git 仓库安装成功")
            return {
                'status': 'success',
                'plugin_id': plugin_id,
                'manifest': manifest,
                'source': self._build_git_install_source(git_url, branch, commit),
                'frontend_build': frontend_build_record,
            }
        except Exception as exc:
            if lifecycle_run is not None and lifecycle_run.status == 'running':
                self._finish_lifecycle_run(lifecycle_run, 'failed', error_message=str(exc))
            raise
        finally:
            shutil.rmtree(tmpdir, ignore_errors=True)

    def _git_task_cache_key(self, task_id: str) -> str:
        """用于 Git 安装/升级任务的进度缓存键。"""
        from src.util.cache_keys import CACHE_PREFIX_PLUGIN_GIT_TASK

        return f"{CACHE_PREFIX_PLUGIN_GIT_TASK}{task_id}"

    def _git_task_running_key(self, kind: str, plugin_id: str | None, git_url: str) -> str:
        """同目标同类型任务的单飞去重键。"""
        from src.util.cache_keys import CACHE_PREFIX_PLUGIN_GIT_TASK

        scope = str(plugin_id or git_url or '').strip().lower()
        return f"{CACHE_PREFIX_PLUGIN_GIT_TASK}running:{kind}:{scope}"

    def _get_running_git_task_id(self, running_key: str) -> str:
        """返回仍处于 running 的既有任务 ID；已结束或不存在时返回空串。"""
        from django.core.cache import cache

        try:
            existing_task_id = cache.get(running_key)
        except Exception as exc:
            Log.warning(f"[PluginManager] 读取 Git 任务去重键失败: {exc}")
            return ''
        if not existing_task_id:
            return ''
        existing = self.get_git_task(str(existing_task_id))
        if existing is not None and existing.get('status') == 'running':
            return str(existing_task_id)
        try:
            cache.delete(running_key)
        except Exception:
            pass
        return ''

    def _save_git_task(self, task_id: str, record: dict) -> None:
        """写入（或覆盖）一条 Git 任务进度记录。"""
        from django.core.cache import cache

        from src.util.cache_keys import CACHE_TTL_PLUGIN_GIT_TASK

        cache.set(self._git_task_cache_key(task_id), record, timeout=CACHE_TTL_PLUGIN_GIT_TASK)

    def get_git_task(self, task_id: str) -> dict | None:
        """读取 Git 任务进度记录；不存在或缓存不可用时返回 None。"""
        from django.core.cache import cache

        if not task_id:
            return None
        try:
            record = cache.get(self._git_task_cache_key(str(task_id)))
        except Exception as exc:
            Log.error(f"[PluginManager] 读取 Git 任务进度失败 task_id={task_id}: {exc}")
            return None
        return dict(record) if isinstance(record, dict) else None

    def start_git_task(
        self,
        *,
        kind: str,
        git_url: str,
        branch: str | None = None,
        plugin_id: str | None = None,
        confirm_sandbox_disable: bool = False,
        approved_permissions: List[str] | None = None,
        operator_id: int | None = None,
    ) -> dict:
        """校验入参后把 Git 克隆与安装提交到后台线程执行。

        ``git clone`` 最长允许 120 秒，属于长耗时外部 IO，禁止在 HTTP / WS
        请求路径内同步执行。同步校验（地址格式、SSRF 目标、分支名）仍在请求
        路径完成，参数不合法时立即抛出 ``ValueError``。

        Args:
            kind: ``install`` / ``upgrade`` / ``check_update``。
            git_url: 仓库地址（升级与检查任务由调用方从安装来源解析）。
            branch: 可选分支。
            plugin_id: 升级任务的目标插件 ID。
            confirm_sandbox_disable: 用户是否确认禁用沙箱。
            approved_permissions: 用户已批准的权限列表。
            operator_id: 发起任务的用户 ID（用于任务完成后的审计）。

        Returns:
            含 ``task_id`` / ``status`` / ``kind`` 的任务受理信息。

        Raises:
            ValueError: 入参非法或任务种类未知。
        """
        from django.core.cache import cache

        from src.util.cache_keys import CACHE_TTL_PLUGIN_GIT_TASK

        if kind not in ('install', 'upgrade', 'check_update'):
            raise ValueError(f'未知的 Git 任务类型: {kind}')
        git_url, branch = self._validate_git_source(git_url, branch)
        if kind in ('upgrade', 'check_update') and not plugin_id:
            raise ValueError('升级任务缺少插件 ID')

        running_key = self._git_task_running_key(kind, plugin_id, git_url)
        running_task_id = self._get_running_git_task_id(running_key)
        if running_task_id:
            return {
                'task_id': running_task_id,
                'status': 'running',
                'kind': kind,
                'deduplicated': True,
            }

        task_id = str(uuid.uuid4())
        record = {
            'task_id': task_id,
            'kind': kind,
            'plugin_id': plugin_id or '',
            'git_url': git_url,
            'branch': branch or '',
            'status': 'running',
            'error_code': '',
            'error_message': '',
            'error_data': {},
            'result': {},
        }
        self._save_git_task(task_id, record)
        # 同一目标同一类型只允许一个运行中任务（页面加载/重复点击不会叠加 clone）。
        created = cache.add(running_key, task_id, timeout=CACHE_TTL_PLUGIN_GIT_TASK)
        if not created:
            running_task_id = self._get_running_git_task_id(running_key)
            if running_task_id:
                return {
                    'task_id': running_task_id,
                    'status': 'running',
                    'kind': kind,
                    'deduplicated': True,
                }
        thread = threading.Thread(
            target=self._run_git_task,
            args=(
                task_id,
                kind,
                plugin_id,
                git_url,
                branch,
                confirm_sandbox_disable,
                approved_permissions,
                operator_id,
            ),
            name=f"plugin-git-{kind}-{task_id[:8]}",
            daemon=True,
        )
        thread.start()
        return {'task_id': task_id, 'status': 'running', 'kind': kind}

    def _release_git_running_key(self, running_key: str) -> None:
        """任务结束后释放单飞去重键（仅当仍指向本任务的语义下清理）。"""
        from django.core.cache import cache

        try:
            cache.delete(running_key)
        except Exception as exc:
            Log.warning(f"[PluginManager] 释放 Git 任务去重键失败: {exc}")

    def _run_git_task(
        self,
        task_id: str,
        kind: str,
        plugin_id: str | None,
        git_url: str,
        branch: str | None,
        confirm_sandbox_disable: bool,
        approved_permissions: List[str] | None,
        operator_id: int | None,
    ) -> None:
        """后台线程主体：执行安装/升级/更新检查并把结论写回缓存。"""
        record = self.get_git_task(task_id) or {
            'task_id': task_id,
            'kind': kind,
            'plugin_id': plugin_id or '',
            'git_url': git_url,
            'branch': branch or '',
            'status': 'running',
        }
        running_key = self._git_task_running_key(kind, plugin_id, git_url)
        try:
            if kind == 'install':
                result = self.install_from_git(
                    git_url,
                    branch=branch,
                    confirm_sandbox_disable=confirm_sandbox_disable,
                    approved_permissions=approved_permissions,
                )
            elif kind == 'upgrade':
                result = self.upgrade_from_git(
                    str(plugin_id),
                    confirm_sandbox_disable=confirm_sandbox_disable,
                    approved_permissions=approved_permissions,
                )
            else:
                result = self.check_git_update(str(plugin_id))
        except Exception as exc:  # noqa: BLE001 - 需要把任意失败落成任务结论
            record.update(self._describe_git_task_failure(exc))
            record['status'] = 'failed'
            self._save_git_task(task_id, record)
            self._release_git_running_key(running_key)
            if record.get('error_code') == 'PLUGIN_GIT_TASK_INTERNAL_ERROR':
                Log.error(f"[PluginManager] Git {kind} 后台任务失败 task_id={task_id}: {exc}")
            return

        record['status'] = 'succeeded'
        record['result'] = result if isinstance(result, dict) else {}
        self._save_git_task(task_id, record)
        self._release_git_running_key(running_key)

        if kind in ('install', 'upgrade') and operator_id:
            resolved_plugin_id = str(record['result'].get('plugin_id') or plugin_id or '')
            try:
                from src.apps.core.audit.publisher import default_audit_publisher

                default_audit_publisher.write_audit(
                    int(operator_id),
                    "Git安装插件" if kind == 'install' else "Git升级插件",
                    "插件管理",
                    f"插件: {resolved_plugin_id} (仓库: {git_url})",
                )
            except Exception as exc:
                Log.warning(f"[PluginManager] 记录 Git {kind} 审计失败 task_id={task_id}: {exc}")

    @staticmethod
    def _describe_git_task_failure(exc: Exception) -> dict:
        """把安装/升级异常映射为可经轮询接口回放的结构化错误。"""
        if isinstance(exc, SandboxNotConfirmedError):
            return {
                'error_code': 'PLUGIN_SANDBOX_CONFIRMATION_REQUIRED',
                'error_message': str(exc) or '该插件禁用了沙箱保护，存在安全风险。确认要安装吗？',
                'error_data': {'plugin_id': exc.plugin_id, 'sandbox_disabled': True},
            }
        if isinstance(exc, PermissionNotApprovedError):
            return {
                'error_code': 'PLUGIN_PERMISSION_APPROVAL_REQUIRED',
                'error_message': str(exc) or '插件启用前需要审批必要权限',
                'error_data': {
                    'plugin_id': exc.plugin_id,
                    'unapproved_permissions': exc.unapproved,
                    'permission_details': exc.permission_details,
                    'permission_approvals': exc.permission_approvals,
                },
            }
        if isinstance(exc, PluginAgreementRequiredError):
            return {
                'error_code': 'PLUGIN_AGREEMENT_REQUIRED',
                'error_message': str(exc) or '启用前需要同意插件协议',
                'error_data': {
                    'plugin_id': exc.plugin_id,
                    'agreements': exc.agreements,
                    'usage_guide': exc.usage_guide,
                },
            }
        if isinstance(exc, PluginDependencyError):
            message = exc.message or f"插件依赖未启用: {', '.join(exc.missing_or_disabled)}"
            return {
                'error_code': 'PLUGIN_DEPENDENCY_MISSING',
                'error_message': message,
                'error_data': {
                    'plugin_id': exc.plugin_id,
                    'missing_or_disabled_dependencies': exc.missing_or_disabled,
                    'detail': message,
                },
            }
        if isinstance(exc, PluginDependencyEnableConfirmationRequiredError):
            return {
                'error_code': 'PLUGIN_DEPENDENCY_ENABLE_CONFIRMATION_REQUIRED',
                'error_message': str(exc) or '依赖插件需要确认一起启用',
                'error_data': {
                    'plugin_id': exc.plugin_id,
                    'dependencies': exc.dependencies,
                },
            }
        if isinstance(exc, ValueError):
            return {
                'error_code': 'PLUGIN_GIT_TASK_INVALID',
                'error_message': str(exc),
                'error_data': {},
            }
        return {
            'error_code': 'PLUGIN_GIT_TASK_INTERNAL_ERROR',
            'error_message': '插件安装任务执行失败，请查看服务端日志',
            'error_data': {},
        }

    def delete_plugin(self, plugin_id: str, cleanup_options: Dict[str, bool] | None = None):
        """触发异步卸载插件，立即返回，后台逐节点通知卸载"""
        from src.apps.plugin.models import Plugin as PluginModel

        cleanup_options = normalize_plugin_delete_cleanup_options(cleanup_options)
        lifecycle_run = None
        with self._uninstall_lock:
            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            if not db_plugin:
                raise ValueError(f'插件 {plugin_id} 不存在')

            if db_plugin.is_builtin or self.is_builtin_plugin(db_plugin.directory_name or plugin_id):
                raise ValueError(f'插件 {plugin_id} 为内置插件，随源码交付，禁止卸载；如需停用请使用禁用操作')

            if db_plugin.status == 'uninstalling':
                raise ValueError(f'插件 {plugin_id} 正在卸载中')

            self._assert_no_enabled_dependents(plugin_id)
            lifecycle_run = self._record_lifecycle_run(
                plugin_id,
                'pre_uninstall',
                'running',
                metadata={'previous_status': db_plugin.status, 'cleanup_options': cleanup_options},
            )

            previous_status = db_plugin.status
            db_plugin.status = 'uninstalling'
            db_plugin.save(update_fields=['status'])

        online_nodes = (
            self._get_online_nodes()
            if self._manifest_declares_node_bundle(db_plugin.manifest)
            else []
        )
        self._save_uninstall_task(
            plugin_id,
            online_nodes,
            previous_status=previous_status,
            cleanup_options=cleanup_options,
        )
        task_info = self._get_uninstall_task(plugin_id)
        if task_info is not None and lifecycle_run is not None:
            task_info['lifecycle_run_id'] = str(lifecycle_run.id)
            from django.core.cache import cache
            cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', task_info, timeout=3600)

        Log.info(f"[PluginManager] 插件 {plugin_id} 开始异步卸载，共 {len(online_nodes)} 个在线节点")

        thread = threading.Thread(
            target=self._run_async_uninstall,
            args=(plugin_id,),
            daemon=True,
        )
        thread.start()

        return {'status': 'uninstalling', 'total_nodes': len(online_nodes), 'cleanup_options': cleanup_options}

    def _get_online_nodes(self) -> List[str]:
        """获取所有在线节点的 UUID 列表"""
        try:
            from src.apps.node_manager.models import Node_BaseInfo
            return [
                str(node_uuid)
                for node_uuid in Node_BaseInfo.objects.filter(online=True)
                .select_related('node')
                .values_list('node__uuid', flat=True)
            ]
        except Exception as e:
            Log.warning(f"[PluginManager] 获取在线节点列表失败: {e}")
            return []

    def _save_uninstall_task(
        self,
        plugin_id: str,
        node_uuids: List[str],
        previous_status: str = 'disabled',
        cleanup_options: Dict[str, bool] | None = None,
    ):
        """将卸载任务信息存入 Redis 缓存"""
        from django.core.cache import cache
        request_id = uuid.uuid4().hex
        cleanup_options = normalize_plugin_delete_cleanup_options(cleanup_options)
        task_info = {
            'plugin_id': plugin_id,
            'total_nodes': len(node_uuids),
            'total_nodes_uuids': [str(node_uuid) for node_uuid in node_uuids],
            'pending_nodes': [str(node_uuid) for node_uuid in node_uuids],
            'sent_nodes': [],
            'processed_nodes': [],
            'failed_nodes': [],
            'offline_nodes': [],
            'status': 'running',
            'started_at': time.time(),
            'request_id': request_id,
            'previous_status': previous_status if previous_status in ('enabled', 'disabled') else 'disabled',
            'cleanup_options': cleanup_options,
            'cleanup_summary': {},
        }
        key = f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}'
        self._remember_uninstall_cache_key(key)
        cache.set(key, task_info, timeout=3600)

    def _update_uninstall_progress(self, plugin_id: str, node_uuid: str, success: bool, error: str = ''):
        """更新卸载进度"""
        from django.core.cache import cache
        task_info = cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}')
        if not task_info:
            return

        node_uuid = str(node_uuid)
        task_info.setdefault('pending_nodes', [])
        task_info.setdefault('sent_nodes', [])
        task_info.setdefault('processed_nodes', [])
        task_info.setdefault('failed_nodes', [])
        task_info.setdefault('offline_nodes', [])

        if success:
            if node_uuid not in task_info['processed_nodes']:
                task_info['processed_nodes'].append(node_uuid)
            task_info['failed_nodes'] = [
                item for item in task_info['failed_nodes']
                if item.get('node_uuid') != node_uuid
            ]
        else:
            if not any(item.get('node_uuid') == node_uuid for item in task_info['failed_nodes']):
                task_info['failed_nodes'].append({'node_uuid': node_uuid, 'error': error})

        for field in ('pending_nodes', 'sent_nodes', 'offline_nodes'):
            while node_uuid in task_info.get(field, []):
                task_info[field].remove(node_uuid)

        cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', task_info, timeout=3600)
        self._maybe_complete_uninstall(plugin_id, task_info)

    def _get_uninstall_task(self, plugin_id: str) -> Optional[Dict]:
        """获取卸载任务进度"""
        from django.core.cache import cache
        return cache.get(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}')

    def purge_plugin_data(self, plugin_id: str, cleanup_options: Dict[str, bool] | None = None):
        """清除内置插件的运行数据，保留源码目录与插件身份。

        与 :meth:`delete_plugin` 的「卸载」语义相对：内置插件随源码交付、
        不可卸载，但其运行数据（数据库动态表、对象存储、本地 data 目录、
        venv）允许按需清空，动态表会在插件下次启用时由 schema 同步重建。
        流程：

        1. 仅内置插件可用，外置插件引导走卸载流程；
        2. 处于启用状态时自动先禁用（节点侧 bundle 运行时随禁用通知卸载，
           消除清理期间的写入竞态）；
        3. 按三个清理开关执行宿主侧清理，源码目录与数据库插件行保持不动；
        4. 清理在后台线程执行，进度经 Redis 任务键上报（生命周期结论落库）。
        """
        from src.apps.plugin.models import Plugin as PluginModel

        cleanup_options = normalize_plugin_delete_cleanup_options(cleanup_options)
        db_plugin = PluginModel.objects.filter(name=plugin_id).first()
        if not db_plugin:
            raise ValueError(f'插件 {plugin_id} 不存在')

        if not (db_plugin.is_builtin or self.is_builtin_plugin(db_plugin.directory_name or plugin_id)):
            raise ValueError(f'插件 {plugin_id} 为外置插件，如需清理数据请直接卸载后重装')

        if db_plugin.status == 'uninstalling':
            raise ValueError(f'插件 {plugin_id} 正在卸载中，无法清理数据')

        previous_status = db_plugin.status
        if db_plugin.status == 'enabled':
            # 自动先禁用：禁用链路会卸载节点侧运行时并落生命周期记录。
            self.disable_plugin(plugin_id)
            db_plugin.refresh_from_db()

        purge_task: Dict[str, object] = {
            'plugin_id': plugin_id,
            'request_id': uuid.uuid4().hex,
            'status': 'running',
            'progress': 0,
            'steps_total': 4,
            'steps_done': 0,
            'current_step': '',
            'cleanup_options': cleanup_options,
            'summary': {},
            'error': '',
        }
        self._save_purge_task(plugin_id, purge_task)
        self._record_lifecycle_run(
            plugin_id,
            'pre_purge',
            'running',
            metadata={'cleanup_options': cleanup_options, 'previous_status': previous_status},
        )

        Log.info(f"[PluginManager] 插件 {plugin_id} 开始后台数据清理（内置插件，源码目录保留）")
        thread = threading.Thread(
            target=self._run_purge_plugin_data,
            args=(plugin_id,),
            daemon=True,
        )
        thread.start()

        return {
            'plugin_id': plugin_id,
            'status': 'purging',
            'cleanup_options': cleanup_options,
        }

    def _save_purge_task(self, plugin_id: str, task_info: Dict) -> None:
        """将内置插件数据清理任务进度写入 Redis。"""
        from django.core.cache import cache

        cache.set(f'{CACHE_KEY_PLUGIN_DATA_PURGE}_{plugin_id}', task_info, timeout=CACHE_TTL_PLUGIN_DATA_PURGE)

    def _get_purge_task(self, plugin_id: str) -> Optional[Dict]:
        """读取内置插件数据清理任务进度。"""
        from django.core.cache import cache

        return cache.get(f'{CACHE_KEY_PLUGIN_DATA_PURGE}_{plugin_id}')

    def get_purge_progress(self, plugin_id: str) -> Optional[Dict]:
        """获取内置插件数据清理进度。"""
        return self._get_purge_task(plugin_id)

    def _run_purge_plugin_data(self, plugin_id: str):
        """在线程中执行内置插件数据清理，按步骤更新 Redis 进度。"""
        from src.apps.plugin.models import Plugin as PluginModel

        task = self._get_purge_task(plugin_id)
        if not task:
            Log.error(f"[PluginManager] 插件 {plugin_id} 数据清理任务信息丢失")
            return

        def _advance(step: str) -> None:
            """推进清理进度计数并把当前步骤写回任务记录。"""
            task['steps_done'] = min(int(task['steps_done']) + 1, int(task['steps_total']))
            task['current_step'] = step
            task['progress'] = int(task['steps_done'] / task['steps_total'] * 100)
            self._save_purge_task(plugin_id, task)

        try:
            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            dir_name = db_plugin.directory_name if db_plugin else plugin_id
            plugin_dir, _is_builtin_dir = self.resolve_plugin_dir(dir_name)
            cleanup_options = normalize_plugin_delete_cleanup_options(task.get('cleanup_options'))
            if cleanup_options["local_data"]:
                migrate_plugin_data(plugin_dir, plugin_id)
                check_data_dir(plugin_id)
            summary: Dict[str, object] = {
                'registered_data': {'requested': cleanup_options['registered_data']},
                'object_storage': {'requested': cleanup_options['object_storage']},
                'local_data': {'requested': cleanup_options['local_data']},
                'venv': {'destroyed': False},
            }

            if cleanup_options['registered_data'] and db_plugin:
                task['current_step'] = 'registered_data'
                self._save_purge_task(plugin_id, task)
                try:
                    from src.apps.plugin.services.gateway.lifecycle import purge_plugin_gateway_data

                    gateway_purge = purge_plugin_gateway_data(plugin_id)
                except Exception as gw_exc:
                    Log.warning(f"[PluginManager] 清理插件 {plugin_id} 网关运行数据失败: {gw_exc}")
                    gateway_purge = {'error': str(gw_exc)}
                reg_summary = self._delete_plugin_database_tables(plugin_id, db_plugin)
                if isinstance(reg_summary, dict):
                    reg_summary['gateway'] = gateway_purge
                summary['registered_data'] = reg_summary
                _advance('registered_data')

            if cleanup_options['object_storage']:
                task['current_step'] = 'object_storage'
                self._save_purge_task(plugin_id, task)
                summary['object_storage'] = self._delete_plugin_object_storage(plugin_id, plugin_dir)
                _advance('object_storage')

            if cleanup_options['local_data']:
                task['current_step'] = 'local_data'
                self._save_purge_task(plugin_id, task)
                summary['local_data'] = self._clear_plugin_data_dir_contents(plugin_id)
                _advance('local_data')

            task['current_step'] = 'venv'
            self._save_purge_task(plugin_id, task)
            try:
                self.destroy_venv(plugin_id)
                summary['venv'] = {'destroyed': True}
            except Exception as exc:
                Log.warning(f"[PluginManager] 清理插件 {plugin_id} 虚拟环境失败: {exc}")
                summary['venv'] = {'destroyed': False, 'error': str(exc)}
            _advance('venv')

            task['status'] = 'succeeded'
            task['summary'] = summary
            task['progress'] = 100
            self._save_purge_task(plugin_id, task)
            self._record_lifecycle_run(
                plugin_id,
                'post_purge',
                'succeeded',
                metadata={'summary': summary},
            )
            Log.info(f"[PluginManager] 插件 {plugin_id} 数据清理完成")
        except Exception as exc:
            Log.error(f"[PluginManager] 插件 {plugin_id} 数据清理失败: {exc}")
            task['status'] = 'failed'
            task['error'] = str(exc)
            self._save_purge_task(plugin_id, task)
            self._record_lifecycle_run(
                plugin_id,
                'post_purge',
                'failed',
                error_message=str(exc),
            )

    def _clear_plugin_data_dir_contents(self, plugin_id: str) -> Dict[str, object]:
        """清空插件 data 目录内容但保留目录本身（内置源码树不动）。"""
        data_dir = str(check_data_dir(plugin_id))
        if not data_dir or not os.path.isdir(data_dir):
            return {'requested': True, 'cleared': False, 'existed': False, 'path': data_dir}
        removed_entries = 0
        for entry in os.listdir(data_dir):
            entry_path = os.path.join(data_dir, entry)
            if os.path.isdir(entry_path) and not os.path.islink(entry_path):
                shutil.rmtree(entry_path)
            else:
                os.remove(entry_path)
            removed_entries += 1
        return {
            'requested': True,
            'cleared': True,
            'existed': True,
            'removed_entries': removed_entries,
            'path': data_dir,
        }

    def _run_async_uninstall(self, plugin_id: str):
        """在线程中运行异步卸载任务"""
        try:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            try:
                loop.run_until_complete(self._do_async_uninstall(plugin_id))
            finally:
                loop.close()
        except Exception as e:
            Log.error(f"[PluginManager] 插件 {plugin_id} 异步卸载线程异常: {e}")
            self._complete_uninstall(plugin_id, success=False, error=str(e))

    async def _do_async_uninstall(self, plugin_id: str):
        """逐节点发送卸载命令，等待确认后完成删除"""
        from django.core.cache import cache

        task_info = self._get_uninstall_task(plugin_id)
        if not task_info:
            Log.error(f"[PluginManager] 插件 {plugin_id} 卸载任务信息丢失")
            return

        all_node_uuids = [str(item) for item in task_info.get('total_nodes_uuids', [])]
        online_node_uuids = self._get_online_nodes()
        offline_node_uuids = [uuid for uuid in all_node_uuids if uuid not in online_node_uuids]

        task_info['offline_nodes'] = offline_node_uuids
        task_info['pending_nodes'] = [
            uuid for uuid in all_node_uuids
            if uuid not in task_info.get('processed_nodes', [])
            and not any(item.get('node_uuid') == uuid for item in task_info.get('failed_nodes', []))
        ]
        from django.core.cache import cache
        cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', task_info, timeout=3600)

        Log.info(f"[PluginManager] 插件 {plugin_id} 卸载：{len(online_node_uuids)} 个在线节点，{len(offline_node_uuids)} 个离线节点")

        for node_uuid in online_node_uuids:
            try:
                Log.debug(f"[PluginManager] 向节点 {node_uuid} 发送插件卸载 RPC: {plugin_id}")
                res = await sync_to_async(default_plugin_rpc.uninstall_bundle, thread_sensitive=False)(
                    node_uuid,
                    plugin_id=plugin_id,
                    remove_files=True,
                    remove_venv=True,
                    uninstall_request_id=str(task_info.get('request_id') or ''),
                )
                latest = self._get_uninstall_task(plugin_id) or task_info
                latest.setdefault('sent_nodes', [])
                if node_uuid not in latest['sent_nodes']:
                    latest['sent_nodes'].append(node_uuid)
                cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', latest, timeout=3600)
                if 'ok' in res:
                    self._update_uninstall_progress(
                        plugin_id,
                        node_uuid,
                        success=bool(res.get('ok')),
                        error=str(res.get('error') or ''),
                    )
            except Exception as e:
                Log.error(f"[PluginManager] 向节点 {node_uuid} 发送卸载命令失败: {e}")
                self._update_uninstall_progress(plugin_id, node_uuid, success=False, error=str(e))

        latest = self._get_uninstall_task(plugin_id) or task_info
        if offline_node_uuids:
            Log.info(f"[PluginManager] 插件 {plugin_id} 等待 {len(offline_node_uuids)} 个离线节点上线后完成卸载")
        self._maybe_complete_uninstall(plugin_id, latest)

    def _collect_plugin_database_tables(self, plugin_id: str, db_plugin) -> list[str]:
        """收集插件声明或运行期注册的动态数据表名。"""
        table_names: set[str] = set()
        table_prefix = normalize_plugin_table_name(plugin_id, 'scope').removesuffix('scope')
        manifest = db_plugin.manifest or {}
        try:
            for definition in normalize_database_models(manifest.get('database_models')):
                table_name = normalize_plugin_table_name(plugin_id, definition['table'])
                if table_name.startswith(table_prefix):
                    table_names.add(table_name)
        except Exception as exc:
            Log.warning(f"[PluginManager] 解析插件 {plugin_id} 清单数据库模型失败（清单损坏可能导致动态表清理不完整）: {exc}")

        for model_class in PluginModelRegistry.iter_plugin_models(plugin_id):
            table_name = str(model_class._meta.db_table or '').strip()
            if table_name and table_name.startswith(table_prefix):
                table_names.add(table_name)
        return sorted(table_names)

    def _delete_plugin_database_tables(self, plugin_id: str, db_plugin) -> dict[str, object]:
        """删除用户确认清理的插件动态数据表。"""
        table_names = self._collect_plugin_database_tables(plugin_id, db_plugin)
        existing_tables = set(connection.introspection.table_names())
        deleted_tables: list[str] = []
        skipped_tables: list[str] = []
        with connection.cursor() as cursor:
            for table_name in table_names:
                if table_name not in existing_tables:
                    skipped_tables.append(table_name)
                    continue
                quoted_table_name = connection.ops.quote_name(table_name)
                if connection.vendor == 'postgresql':
                    cursor.execute(f'DROP TABLE IF EXISTS {quoted_table_name} CASCADE')
                else:
                    cursor.execute(f'DROP TABLE IF EXISTS {quoted_table_name}')
                deleted_tables.append(table_name)
        from src.apps.package_proxy.services.plugin_locks import forget_plugin
        forget_plugin(plugin_id)
        return {
            'requested': True,
            'deleted_tables': deleted_tables,
            'skipped_tables': skipped_tables,
        }

    def _delete_plugin_object_storage(self, plugin_id: str, plugin_dir: str) -> dict[str, object]:
        """删除用户确认清理的插件对象存储命名空间。"""
        adapter = StoragePortAdapter(plugin_id, plugin_dir)
        from src.apps.plugin.ports.storage import build_plugin_namespace

        namespace = build_plugin_namespace(plugin_id)
        deleted_keys: list[str] = []
        deleted_count = 0
        cursor = None
        for _ in range(2000):
            page = adapter.list_objects_page(plugin_id, cursor=cursor, limit=500)
            keys = tuple(item.key for item in page.items)
            previous = cursor or ""
            for key in keys:
                if not key.startswith(namespace) or key <= previous:
                    raise RuntimeError("插件对象清理列表越界或未按顺序推进")
                previous = key
            if page.next_cursor is not None and (not keys or page.next_cursor != keys[-1]):
                raise RuntimeError("插件对象清理游标无效")
            for key in keys:
                adapter.delete_object(plugin_id, key)
                deleted_count += 1
                if len(deleted_keys) < 50:
                    deleted_keys.append(key)
            cursor = page.next_cursor
            if cursor is None:
                if adapter.list_objects_page(plugin_id, limit=1).items:
                    raise RuntimeError("插件对象清理后仍有未删除对象")
                return {
                    'requested': True,
                    'deleted_count': deleted_count,
                    'deleted_keys': deleted_keys,
                    'truncated': deleted_count > 50,
                }
        raise RuntimeError("插件对象清理超过单次扫描上限，请重试")

    def _preserve_plugin_data_dir(self, plugin_id: str) -> dict[str, object]:
        """在未选择清理本地工作数据时迁移保留插件 data 目录。"""
        source_dir = str(check_data_dir(plugin_id))
        if not os.path.isdir(source_dir):
            return {'requested': False, 'preserved': False, 'path': ''}
        retention_root = os.path.join(settings.DATA_DIR, 'plugin-retained', plugin_id)
        if Path(retention_root).parent.is_symlink() or Path(retention_root).is_symlink():
            raise PermissionError("保留目录不能是链接")
        os.makedirs(retention_root, mode=0o700, exist_ok=True)
        target_dir = os.path.join(retention_root, f"{int(time.time())}-{uuid.uuid4().hex[:8]}")
        shutil.move(source_dir, target_dir)
        return {'requested': False, 'preserved': True, 'path': target_dir}

    def _complete_uninstall(self, plugin_id: str, success: bool, error: str = ''):
        """完成卸载：删除文件、数据库记录，更新状态"""
        from src.apps.plugin.models import Plugin as PluginModel

        if not success:
            self._fail_uninstall(plugin_id, error)
            return

        try:
            loaded = self._registry.get_plugin(plugin_id)
            if loaded:
                try:
                    self.unload_plugin(plugin_id)
                except Exception as e:
                    Log.warning(f"[PluginManager] 卸载插件 {plugin_id} 时出错: {e}")

            db_plugin = PluginModel.objects.filter(name=plugin_id).first()
            dir_name = db_plugin.directory_name if db_plugin else plugin_id

            # 内置插件位于只读源码树（src/plugins），卸载流程不得触碰其目录。
            plugin_dir, is_builtin_dir = self.resolve_plugin_dir(dir_name)
            if not plugin_dir and db_plugin and not db_plugin.is_builtin:
                plugin_dir = os.path.join(self.get_plugins_dir(), dir_name)
            migrate_plugin_data(plugin_dir, plugin_id)
            local_data_dir = check_data_dir(plugin_id)
            task_info = self._get_uninstall_task(plugin_id)
            cleanup_options = normalize_plugin_delete_cleanup_options(
                (task_info or {}).get('cleanup_options')
            )
            cleanup_summary: dict[str, object] = {
                'registered_data': {'requested': cleanup_options['registered_data']},
                'object_storage': {'requested': cleanup_options['object_storage']},
                'local_data': {'requested': cleanup_options['local_data']},
            }
            if db_plugin and cleanup_options['registered_data']:
                cleanup_summary['registered_data'] = self._delete_plugin_database_tables(plugin_id, db_plugin)
            if cleanup_options['object_storage']:
                cleanup_summary['object_storage'] = self._delete_plugin_object_storage(plugin_id, plugin_dir)
            if cleanup_options['local_data']:
                if local_data_dir.exists():
                    shutil.rmtree(local_data_dir)
                cleanup_summary['local_data'] = {'requested': True, 'preserved': False, 'path': ''}
            else:
                cleanup_summary['local_data'] = self._preserve_plugin_data_dir(plugin_id)
            if plugin_dir and os.path.exists(plugin_dir):
                try:
                    self.destroy_venv(plugin_id)
                except Exception as exc:
                    Log.warning(f"[PluginManager] 删除插件 {plugin_id} 虚拟环境失败: {exc}")
                if is_builtin_dir:
                    Log.warning(f"[PluginManager] 插件 {plugin_id} 为内置插件，跳过源码目录删除")
                else:
                    shutil.rmtree(plugin_dir, ignore_errors=True)
                    Log.info(f"[PluginManager] 插件 {plugin_id} 目录已删除")

            self._record_lifecycle_run(
                plugin_id,
                'post_uninstall',
                'succeeded',
                metadata={
                    'note': '卸载完成，长期生命周期历史已归档到 plugin_lifecycle_history',
                    'cleanup_options': cleanup_options,
                    'cleanup_summary': cleanup_summary,
                },
            )
            if db_plugin:
                delete_plugin_definitions(plugin_id)
                db_plugin.delete()
                Log.info(f"[PluginManager] 插件 {plugin_id} 数据库记录已删除")
            try:
                from src.apps.core.host_process.services import HostProcessService

                HostProcessService().purge_plugin_runtime(plugin_id)
            except Exception as exc:
                Log.warning(f"[PluginManager] 清理插件 {plugin_id} 托管子进程运行时失败: {exc}")
            PluginModelRegistry.unregister_plugin(plugin_id)

            self._register_dynamic_urls()

            if task_info:
                task_info['status'] = 'completed'
                task_info['error'] = error
                task_info['cleanup_summary'] = cleanup_summary
                from django.core.cache import cache
                cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', task_info, timeout=300)

            Log.success(f"[PluginManager] 插件 {plugin_id} 卸载完成")
        except Exception as e:
            Log.error(f"[PluginManager] 插件 {plugin_id} 完成卸载时出错: {e}")
            task_info = self._get_uninstall_task(plugin_id)
            if task_info:
                task_info['status'] = 'failed'
                task_info['error'] = str(e)
                from django.core.cache import cache
                cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', task_info, timeout=300)

    def _fail_uninstall(self, plugin_id: str, error: str = ''):
        """节点 ACK 失败时回滚服务端插件状态，保留文件和 DB 记录供重试。"""
        from src.apps.plugin.models import Plugin as PluginModel

        task_info = self._get_uninstall_task(plugin_id) or {}
        previous_status = task_info.get('previous_status') or 'disabled'
        if previous_status not in ('enabled', 'disabled'):
            previous_status = 'disabled'
        error_message = (error or '节点插件卸载未全部确认').strip()[:2000]

        try:
            PluginModel.objects.filter(name=plugin_id).update(
                status=previous_status,
                error_message=error_message,
            )
            self._set_runtime_error(plugin_id, error_message)
            self._record_lifecycle_run(
                plugin_id,
                'pre_uninstall',
                'rolled_back',
                error_message=error_message,
                rollback_result={'status_restored': previous_status},
            )
            if task_info:
                task_info['status'] = 'failed'
                task_info['error'] = error_message
                from django.core.cache import cache
                cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', task_info, timeout=300)
            Log.error(f"[PluginManager] 插件 {plugin_id} 卸载失败，已恢复状态为 {previous_status}: {error_message}")
        except Exception as e:
            Log.error(f"[PluginManager] 插件 {plugin_id} 卸载失败状态回滚失败: {e}")
            if task_info:
                task_info['status'] = 'failed'
                task_info['error'] = str(e)
                from django.core.cache import cache
                cache.set(f'{CACHE_KEY_PLUGIN_UNINSTALL}_{plugin_id}', task_info, timeout=300)

    def get_uninstall_progress(self, plugin_id: str) -> Optional[Dict]:
        """获取插件卸载进度"""
        return self._get_uninstall_task(plugin_id)

    def handle_uninstall_result(self, plugin_id: str, node_uuid: str, ok: bool, error: str = '', request_id: str = None):
        """处理节点插件卸载 ACK。"""
        task_info = self._get_uninstall_task(plugin_id)
        if not task_info:
            if not request_id:
                return
            Log.warning(f"[PluginManager] 收到未知插件卸载结果: plugin={plugin_id}, node={node_uuid}")
            return
        expected_request_id = task_info.get('request_id')
        if expected_request_id and request_id and request_id != expected_request_id:
            Log.debug(f"[PluginManager] 忽略过期插件卸载结果: plugin={plugin_id}, node={node_uuid}")
            return
        self._update_uninstall_progress(plugin_id, str(node_uuid), success=ok, error=error)

    def mark_uninstall_node_offline(self, node_uuid: str):
        """节点断开时把已下发但未 ACK 的卸载任务挪回 offline/pending。"""
        from django.core.cache import cache
        node_uuid = str(node_uuid)
        for key in self._iter_uninstall_cache_keys():
            task_info = cache.get(key)
            if not task_info or task_info.get('status') != 'running':
                continue
            if node_uuid not in task_info.get('total_nodes_uuids', []):
                continue
            if node_uuid in task_info.get('processed_nodes', []):
                continue
            if any(item.get('node_uuid') == node_uuid for item in task_info.get('failed_nodes', [])):
                continue
            task_info.setdefault('offline_nodes', [])
            task_info.setdefault('pending_nodes', [])
            task_info.setdefault('sent_nodes', [])
            if node_uuid not in task_info['offline_nodes']:
                task_info['offline_nodes'].append(node_uuid)
            if node_uuid not in task_info['pending_nodes']:
                task_info['pending_nodes'].append(node_uuid)
            while node_uuid in task_info['sent_nodes']:
                task_info['sent_nodes'].remove(node_uuid)
            cache.set(key, task_info, timeout=3600)

    def _iter_uninstall_cache_keys(self) -> List[str]:
        """枚举所有卸载任务缓存键：优先扫描 Redis，失败时回退进程内记录。"""
        from django.core.cache import cache
        try:
            from src.util.redis_client import get_redis_client

            pattern = cache.make_key(f'{CACHE_KEY_PLUGIN_UNINSTALL}_*')
            key_prefix = cache.make_key('')
            redis_client = get_redis_client(pattern, write=False)
            keys: list[str] = []
            for raw_key in redis_client.scan_iter(match=pattern, count=100):
                decoded_key = raw_key.decode() if isinstance(raw_key, bytes) else str(raw_key)
                logical_key = (
                    decoded_key[len(key_prefix):]
                    if key_prefix and decoded_key.startswith(key_prefix)
                    else decoded_key
                )
                if logical_key not in keys:
                    keys.append(logical_key)
                    self._remember_uninstall_cache_key(logical_key)
            with self._uninstall_lock:
                for logical_key in self._uninstall_cache_keys:
                    if logical_key not in keys:
                        keys.append(logical_key)
            return keys
        except Exception:
            with self._uninstall_lock:
                return list(self._uninstall_cache_keys.keys())

    def _remember_uninstall_cache_key(self, key: str):
        """把卸载缓存键登记进进程内有界集合，供 Redis 扫描失败时兜底遍历。"""
        with self._uninstall_lock:
            _put_bounded(self._uninstall_cache_keys, key, None, MAX_UNINSTALL_CACHE_KEYS)

    def _maybe_complete_uninstall(self, plugin_id: str, task_info: Dict):
        """当全部节点均已确认或失败时，收敛卸载任务终态。"""
        if not task_info or task_info.get('status') != 'running':
            return
        total_nodes = set(str(item) for item in task_info.get('total_nodes_uuids', []))
        processed = set(str(item) for item in task_info.get('processed_nodes', []))
        failed = set(str(item.get('node_uuid')) for item in task_info.get('failed_nodes', []))
        if total_nodes and not total_nodes.issubset(processed | failed):
            return
        self._complete_uninstall(plugin_id, success=not failed, error='; '.join(
            item.get('error', '') for item in task_info.get('failed_nodes', [])
        ))

    def check_pending_uninstalls_for_node(self, node_uuid: str):
        """节点上线时检查是否有待卸载的插件，补发卸载命令"""
        from django.core.cache import cache

        for key in self._iter_uninstall_cache_keys():
            try:
                task_info = cache.get(key)
                if not task_info or task_info.get('status') != 'running':
                    continue

                offline_nodes = task_info.get('offline_nodes', [])
                if node_uuid in offline_nodes:
                    plugin_id = task_info['plugin_id']
                    Log.info(f"[PluginManager] 节点 {node_uuid} 上线，补发插件 {plugin_id} 卸载命令")

                    import asyncio

                    async def send_uninstall():
                        """向刚上线的节点补发一次插件卸载 RPC。"""
                        await sync_to_async(default_plugin_rpc.uninstall_bundle, thread_sensitive=False)(
                            node_uuid,
                            plugin_id=plugin_id,
                            remove_files=True,
                            remove_venv=True,
                            uninstall_request_id=str(task_info.get('request_id') or ''),
                        )

                    try:
                        loop = asyncio.get_event_loop()
                        if loop.is_running():
                            asyncio.ensure_future(send_uninstall())
                        else:
                            loop.run_until_complete(send_uninstall())
                    except RuntimeError:
                        asyncio.run(send_uninstall())

                    while node_uuid in offline_nodes:
                        offline_nodes.remove(node_uuid)
                    task_info.setdefault('sent_nodes', [])
                    if node_uuid not in task_info['sent_nodes']:
                        task_info['sent_nodes'].append(node_uuid)
                    cache.set(key, task_info, timeout=3600)
            except Exception as e:
                Log.warning(f"[PluginManager] 检查节点 {node_uuid} 待卸载插件时出错: {e}")

    def _find_plugin_directory(self, extract_dir: str) -> Optional[str]:
        """在解压目录内定位插件根目录：优先本目录，再下探一层子目录。"""
        manifest_path = os.path.join(extract_dir, 'plugin.yaml')
        if os.path.isfile(manifest_path):
            return extract_dir

        for entry in os.listdir(extract_dir):
            entry_path = os.path.join(extract_dir, entry)
            if os.path.isdir(entry_path):
                manifest_path = os.path.join(entry_path, 'plugin.yaml')
                if os.path.isfile(manifest_path):
                    return entry_path

        return None

    def _safe_extract_zip(self, zf: zipfile.ZipFile, extract_dir: str):
        """安全解压 ZIP：拒绝路径穿越、链接、设备文件，并按实际落盘字节限流防压缩炸弹。"""
        import stat
        max_total_bytes = MAX_PLUGIN_ARCHIVE_TOTAL_BYTES  # 解压总上限，防伪造头 Zip Bomb
        total_written = 0
        members = zf.infolist()
        for member in members:
            target_path = os.path.join(extract_dir, member.filename)
            if not self._is_path_inside(extract_dir, target_path):
                raise ValueError(f'压缩包包含非法路径: {member.filename}')
            unix_mode = (member.external_attr >> 16) & 0o777777
            if stat.S_ISLNK(unix_mode):
                raise ValueError(f'压缩包包含非法链接: {member.filename}')
            if stat.S_ISBLK(unix_mode) or stat.S_ISCHR(unix_mode) or stat.S_ISFIFO(unix_mode) or stat.S_ISSOCK(unix_mode):
                raise ValueError(f'压缩包包含非法设备文件: {member.filename}')
            if member.compress_size:
                ratio = member.file_size / max(member.compress_size, 1)
                if member.file_size >= MIN_PLUGIN_ZIP_RATIO_CHECK_BYTES and ratio > MAX_PLUGIN_ZIP_COMPRESSION_RATIO:
                    raise ValueError(f'压缩包条目压缩比异常，疑似压缩炸弹: {member.filename}')
        # 流式解包并按实际落盘字节数强限，不信任 ZIP 中央目录声明的 file_size
        for member in members:
            target_path = os.path.realpath(os.path.join(extract_dir, member.filename))
            if not self._is_path_inside(extract_dir, target_path):
                raise ValueError(f'压缩包包含非法路径: {member.filename}')
            if member.is_dir():
                os.makedirs(target_path, exist_ok=True)
                continue
            os.makedirs(os.path.dirname(target_path), exist_ok=True)
            with zf.open(member, 'r') as src, open(target_path, 'wb') as dst:
                while True:
                    chunk = src.read(64 * 1024)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > max_total_bytes:
                        raise ValueError('压缩包解压总大小超过上限，疑似压缩炸弹')
                    dst.write(chunk)

    def _safe_extract_tar(self, tf: tarfile.TarFile, extract_dir: str):
        """安全解压 tar：拒绝设备文件、路径穿越与越界链接，并以 data 过滤器解包。"""
        members = tf.getmembers()
        total_size = sum(member.size for member in members if member.isfile())
        if total_size > MAX_PLUGIN_ARCHIVE_TOTAL_BYTES:
            raise ValueError('压缩包解压总大小超过上限，疑似压缩炸弹')
        for member in members:
            if member.isdev():
                raise ValueError(f'压缩包包含非法设备文件: {member.name}')
            target_path = os.path.join(extract_dir, member.name)
            if not self._is_path_inside(extract_dir, target_path):
                raise ValueError(f'压缩包包含非法路径: {member.name}')
            if member.issym() or member.islnk():
                link_target = member.linkname
                if member.issym() and not os.path.isabs(link_target):
                    link_target = os.path.join(os.path.dirname(target_path), link_target)
                if not self._is_path_inside(extract_dir, link_target):
                    raise ValueError(f'压缩包包含非法链接: {member.name}')
        tf.extractall(extract_dir, filter='data')


plugin_manager = PluginManager()
