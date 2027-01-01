"""插件加载器：清单解析校验、沙箱检查、模块导入与生命周期注册/注销。"""

import copy
import os
import sys
import importlib
import importlib.util
from importlib.machinery import ModuleSpec
from importlib._bootstrap import _ModuleLockManager
import inspect
import re
import threading
import time
import yaml
from collections import OrderedDict
from collections.abc import Mapping, Sequence
from functools import wraps
from typing import Dict, List, Optional, Any

from src.util.logger import Log
from src.apps.plugin.core.data_migration import migrate_plugin_data
from src.plugin_sdk.runtime import bind_context, bind_plugin, get_context
from src.apps.plugin.base import BasePlugin, PluginContext
from src.apps.plugin.core.event_bus import EventBus
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.core.node_channel_policy import validate_plugin_node_channel_policy
from src.apps.plugin.core.help_manifest import (
    normalize_plugin_docs_definitions,
    register_plugin_docs,
    unregister_plugin_docs,
)
from src.apps.plugin.core.registry import (
    normalize_config_entry_definition,
    normalize_dashboard_definition,
    normalize_frontend_asset_files,
    normalize_frontend_dependencies,
    normalize_frontend_entry_file,
)
from src.apps.plugin.services.slot_registry import (
    InvalidHostSlotContribution,
    SlotRegistry,
    normalize_host_slot_entries,
)
from src.apps.plugin.core.sandbox import PluginSandbox, PluginExecutionError
from src.plugin_sdk.hook_registry import HookRegistry, HookDefinitions
from src.plugin_sdk.hooks import clear_declared_hooks_for_module
from src.apps.plugin.core.venv_manager import plugin_venv_manager
from src.apps.plugin.core.capabilities import build_runtime_capability_set
from src.apps.plugin.core.manifest_v2 import (
    normalize_api_v2_data_contract,
    normalize_api_v2_guard_contract,
)
from src.apps.plugin.guard_registration import (
    register_plugin_guard,
    unregister_plugin_guard,
)
from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter, SdkPluginAdapter, build_sdk_plugin_class
from src.apps.permission_manager.models import PermissionCode
from src.apps.plugin.core.definitions import (
    ensure_manifest_definitions_registered, validate_manifest_definitions,
    normalize_permission_name,
)
from src.apps.plugin.ports.storage import StorageQuotaConfig
from src.apps.plugin.ports.telemetry import TelemetryAccessSpec
from src.apps.plugin.permissions import (
    get_manifest_permission_names,
    get_missing_permission_requirement_declarations,
    is_known_plugin_permission,
)
from src.apps.plugin.core.management_commands import normalize_management_command_definitions
from src.apps.plugin.core.gateway_manifest import (
    parse_services as parse_gateway_services,
    serialize_services as serialize_gateway_services,
    validate_gateway_service_bindings,
)


try:
    from yaml import CSafeLoader as ManifestLoader
except ImportError:
    from yaml import SafeLoader as ManifestLoader

MANIFEST_FILENAME = 'plugin.yaml'

REQUIRED_MANIFEST_FIELDS = ['id', 'name', 'version']
# 插件分组字段值域：与插件管理页展示分组一一对应（外置插件不声明 group，
# 由宿主统一归入 custom 分组）。
MANIFEST_GROUP_WHITELIST = frozenset({"auth", "message", "training", "ops", "devtools", "ups"})
MAX_DISCOVERY_CACHE_ENTRIES = 128
MAX_MANIFEST_CACHE_ENTRIES = 512
_PLUGIN_MODULE_LOCK = threading.RLock()


def _serialize_plugin_modules(method):
    """装饰器：把插件模块的导入/加载操作串行化到全局模块锁内。"""
    @wraps(method)
    def synchronized(*args, **kwargs):
        """持锁执行被装饰的插件模块操作。"""
        with _PLUGIN_MODULE_LOCK:
            return method(*args, **kwargs)
    return synchronized


def _publish_plugin_lifecycle_event(event_name: str, plugin_id: str, version: str) -> None:
    """发布插件加载/卸载事件到插件总线（契约名 system.plugin_loaded / system.plugin_unloaded）。

    生命周期事件是宿主内置契约事件，经统一入口 host_publish_plugin_event 发布
    （打错名不上总线、敏感字段脱敏、失败不阻断宿主主流程）。载荷只含插件身份
    与版本，不含 manifest 内部细节或代码路径。
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(
            event_name,
            {"plugin_id": plugin_id, "version": version},
        )
    except Exception as exc:
        Log.warning(f"[PluginLoader] 发布插件生命周期事件 {event_name} {plugin_id} 失败: {exc}")


def manifest_disables_sandbox(manifest: Dict) -> bool:
    """判断清单是否声明禁用沙箱（显式开关或 trusted_builtin 运行配置）。"""
    runtime = manifest.get('runtime') or {}
    return bool(manifest.get('disable_sandbox', False) or runtime.get('profile') == 'trusted_builtin')


def manifest_execution_timeout_seconds(manifest: Dict) -> int | None:
    """读取插件声明的单次沙箱执行超时秒数。

    默认沙箱超时为 30 秒，只适合短调用；需要跨节点等待分钟级准备动作的
    插件可在 ``runtime.execution_timeout_seconds`` 中显式放宽。声明必须
    是 1..3600 的整数，缺省返回 ``None`` 表示沿用默认值。

    Args:
        manifest: 已解析的插件清单。

    Returns:
        声明的超时秒数，未声明时为 ``None``。

    Raises:
        ValueError: 声明值不是 1..3600 的整数。
    """
    runtime = manifest.get('runtime') or {}
    if not isinstance(runtime, dict):
        raise ValueError('runtime 必须是对象')
    value = runtime.get('execution_timeout_seconds')
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or not 1 <= value <= 3600:
        raise ValueError('runtime.execution_timeout_seconds 必须是 1..3600 的整数')
    return value

# 合法权限集直接从 PLUGIN_PERMISSIONS 派生，避免两处定义漂移
from src.apps.plugin.permissions import PLUGIN_PERMISSIONS as _PLUGIN_PERM_MAP

VALID_PERMISSIONS = set(_PLUGIN_PERM_MAP.keys())


PLUGIN_ID_PATTERN = re.compile(r'^[A-Za-z0-9_-]+$')
RESERVED_PLUGIN_IDS = frozenset({
    'install',
    'upload',
    'install-git',
    'git-tasks',
    'events',
    'login-methods',
    'components',
    'slots',
    'config-entries',
    'dashboard',
    'permissions',
    'permission-risks',
    'devtools',
    'gateway',
})
PLUGIN_CALLABLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_.-]+$')
TELEMETRY_SUPER_TABLES = {
    'st_node_usage',
    'st_node_cpu_core',
    'st_node_network',
    'st_node_accelerator',
    'st_node_accelerator_process',
    'st_plugin_metric',
}


def validate_plugin_id(plugin_id: str, field_name: str = '插件ID') -> str:
    """校验插件 ID：非空、字符集合法且不与系统路由保留词冲突。"""
    plugin_id = str(plugin_id or '').strip()
    if not plugin_id:
        raise ValueError(f"{field_name}不能为空")
    if not PLUGIN_ID_PATTERN.match(plugin_id):
        raise ValueError(f"无效的{field_name}: {plugin_id}，只允许字母、数字、下划线和连字符")
    if plugin_id.lower() in RESERVED_PLUGIN_IDS:
        raise ValueError(f"无效的{field_name}: {plugin_id} 为系统路由保留词")
    return plugin_id


def normalize_plugin_dependency_definition(definition: Any, plugin_id: str = '') -> Dict[str, Any]:
    """把单条依赖声明（字符串或字典）规范化为 {id, version, optional} 结构。"""
    if isinstance(definition, str):
        dep_id = validate_plugin_id(definition, '依赖插件ID')
        version = ''
        optional = False
    elif isinstance(definition, dict):
        dep_id = validate_plugin_id(
            definition.get('id') or definition.get('plugin_id') or definition.get('name'),
            '依赖插件ID',
        )
        version = str(definition.get('version') or '').strip()
        optional = bool(definition.get('optional', False))
    else:
        raise ValueError(f"无效的插件依赖定义: {definition}")

    if plugin_id and dep_id == plugin_id:
        raise ValueError(f"插件 {plugin_id} 不能依赖自身")

    return {
        'id': dep_id,
        'version': version,
        'optional': optional,
    }


def normalize_plugin_dependencies(plugin_id: str, dependencies: Any) -> List[Dict[str, Any]]:
    """规范化插件依赖列表（必须是列表，逐条归一化并拒绝自依赖）。"""
    if dependencies in (None, ''):
        return []
    if not isinstance(dependencies, list):
        raise ValueError("插件 dependencies 必须是列表")
    return [
        normalize_plugin_dependency_definition(dep, plugin_id)
        for dep in dependencies
    ]


def normalize_plugin_callable_name(name: str, field_name: str = 'name') -> str:
    """校验并规范化插件可调用名（handler/task/stream 等标识）。"""
    name = str(name or '').strip()
    if not name:
        raise ValueError(f"插件调用定义 {field_name} 不能为空")
    if not PLUGIN_CALLABLE_NAME_PATTERN.match(name):
        raise ValueError(f"无效的插件调用定义 {field_name}: {name}")
    return name


def _localized_text_has_value(value: Any) -> bool:
    """判断本地化文本（字符串/字典/其他）是否含有效内容。"""
    if isinstance(value, str):
        return bool(value.strip())
    if isinstance(value, dict):
        return any(str(item or '').strip() for item in value.values())
    return value is not None and bool(str(value).strip())


def normalize_plugin_agreements(agreements: Any) -> List[Dict[str, Any]]:
    """规范化插件协议声明：ID 唯一、标题与正文必填，输出冻结结构。"""
    if agreements in (None, ''):
        return []
    if not isinstance(agreements, list):
        raise ValueError("插件 agreements 必须是列表")

    normalized = []
    seen = set()
    for index, agreement in enumerate(agreements, start=1):
        if not isinstance(agreement, dict):
            raise ValueError(f"无效的插件协议定义: {agreement}")
        agreement_id = str(agreement.get('id') or agreement.get('key') or f"agreement-{index}").strip()
        if not PLUGIN_CALLABLE_NAME_PATTERN.match(agreement_id):
            raise ValueError(f"无效的插件协议 ID: {agreement_id}")
        if agreement_id in seen:
            raise ValueError(f"重复的插件协议 ID: {agreement_id}")
        title = agreement.get('title') or agreement.get('name')
        content = agreement.get('content') or agreement.get('text') or agreement.get('description')
        if not _localized_text_has_value(title):
            raise ValueError(f"插件协议 {agreement_id} 缺少 title")
        if not _localized_text_has_value(content):
            raise ValueError(f"插件协议 {agreement_id} 缺少 content")
        seen.add(agreement_id)
        normalized.append({
            'id': agreement_id,
            'type': str(agreement.get('type') or agreement.get('category') or 'agreement').strip() or 'agreement',
            'title': title,
            'summary': agreement.get('summary') or agreement.get('subtitle') or '',
            'content': content,
            'version': str(agreement.get('version') or '1').strip() or '1',
            'required': agreement.get('required') is not False,
            'url': str(agreement.get('url') or '').strip(),
        })
    return normalized


class PluginModuleLoadError(Exception):
    """插件模块加载失败异常：携带插件、模块与错误类型上下文。"""

    def __init__(self, plugin_id: str, module_name: str, message: str, error_type: str = ''):
        """记录加载失败的插件、模块、消息与错误类型。"""
        self.plugin_id = plugin_id
        self.module_name = module_name
        self.message = message
        self.error_type = error_type or self.__class__.__name__
        super().__init__(f"插件 {plugin_id} 模块 {module_name} 加载失败: {message}")

    def to_dict(self):
        """返回加载失败的序列化字典表示。"""
        return {
            'plugin_id': self.plugin_id,
            'module': self.module_name,
            'error_type': self.error_type,
            'message': self.message,
        }


class PluginLoader:
    """插件加载器单例：管理发现缓存、清单缓存与插件加载/卸载状态。"""

    _instance = None
    _instance_lock = threading.Lock()

    def __new__(cls):
        """双重检查锁定创建单例并初始化内部缓存结构。"""
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._loaded_plugins: Dict[str, Dict] = {}
                    cls._instance._discovery_cache: OrderedDict[str, Dict] = OrderedDict()
                    cls._instance._manifest_cache: OrderedDict[str, Dict] = OrderedDict()
                    cls._instance._cache_lock = threading.RLock()
        return cls._instance

    @classmethod
    def reset(cls):
        """重置单例（主要用于测试隔离）。"""
        cls._instance = None

    def _path_signature(self, path: str):
        """计算路径的 (mtime_ns, size) 签名，路径不存在时返回 None。"""
        try:
            st = os.stat(path)
        except OSError:
            return None
        return st.st_mtime_ns, st.st_size

    def _root_signature(self, plugins_dir: str):
        """插件根目录签名：根目录 stat 叠加一层子目录 stat。

        分组布局（根/组目录/插件目录）下，组内新增插件只改变组目录
        mtime 而不改变根目录 mtime，因此签名必须包含子目录信息，否则
        发现缓存会把新插件挡在门外。
        """
        root_sig = self._path_signature(plugins_dir)
        if root_sig is None:
            return None
        child_sigs = []
        try:
            for entry in os.listdir(plugins_dir):
                child_sig = self._path_signature(os.path.join(plugins_dir, entry))
                if child_sig is not None:
                    child_sigs.append((entry, child_sig))
        except OSError:
            return root_sig
        return root_sig, tuple(sorted(child_sigs))

    def _put_bounded_cache(self, cache: OrderedDict, key: str, value: Dict, max_entries: int):
        """写入 LRU 有界缓存并淘汰超额条目。"""
        cache[key] = value
        cache.move_to_end(key)
        while len(cache) > max_entries:
            cache.popitem(last=False)

    def invalidate_caches(self, path: str = None):
        """失效发现与清单缓存：无路径清全部，有路径按条目失效。"""
        with self._cache_lock:
            if path is None:
                self._discovery_cache.clear()
                self._manifest_cache.clear()
                return
            self._discovery_cache.pop(path, None)
            self._manifest_cache.pop(os.path.join(path, MANIFEST_FILENAME), None)
            self._manifest_cache.pop(path, None)

    def discover_plugin_dirs(self, plugins_dir: str) -> List[str]:
        """发现插件目录，返回插件目录绝对路径列表。

        支持两种布局：根目录下平铺插件（``根/<plugin-id>/plugin.yaml``），
        以及一层分组目录（``根/<group>/<plugin-id>/plugin.yaml``，内置插
        件组的 git 子模块挂载形态）。带点号开头的隐藏目录一律跳过。
        """
        if not os.path.isdir(plugins_dir):
            return []
        signature = self._root_signature(plugins_dir)
        if signature is not None:
            with self._cache_lock:
                cached = self._discovery_cache.get(plugins_dir)
                if cached and cached.get('signature') == signature:
                    self._discovery_cache.move_to_end(plugins_dir)
                    return list(cached.get('dirs', []))

        discovered = []
        for entry in os.listdir(plugins_dir):
            plugin_path = os.path.join(plugins_dir, entry)
            if not os.path.isdir(plugin_path) or '.' in entry:
                continue
            if os.path.isfile(os.path.join(plugin_path, MANIFEST_FILENAME)):
                discovered.append(plugin_path)
                continue
            # 分组目录：组内再扫一层
            for sub_entry in os.listdir(plugin_path):
                sub_path = os.path.join(plugin_path, sub_entry)
                if (
                    os.path.isdir(sub_path)
                    and '.' not in sub_entry
                    and os.path.isfile(os.path.join(sub_path, MANIFEST_FILENAME))
                ):
                    discovered.append(sub_path)
        if signature is not None:
            with self._cache_lock:
                self._put_bounded_cache(
                    self._discovery_cache,
                    plugins_dir,
                    {
                        'signature': signature,
                        'dirs': list(discovered),
                    },
                    MAX_DISCOVERY_CACHE_ENTRIES,
                )
        return discovered

    def discover_plugins(self, plugins_dir: str) -> List[str]:
        """发现插件目录名列表（目录 basename；兼容既有平铺调用方）。"""
        return [os.path.basename(path) for path in self.discover_plugin_dirs(plugins_dir)]

    def load_manifest(self, plugin_dir: str) -> Dict:
        """读取并校验插件清单，带 mtime 签名的有界缓存。"""
        manifest_path = os.path.join(plugin_dir, MANIFEST_FILENAME)
        if not os.path.isfile(manifest_path):
            raise ValueError(f"插件清单文件不存在: {manifest_path}")
        signature = self._path_signature(manifest_path)
        if signature is not None:
            with self._cache_lock:
                cached = self._manifest_cache.get(manifest_path)
                if cached and cached.get('signature') == signature:
                    self._manifest_cache.move_to_end(manifest_path)
                    return copy.deepcopy(cached.get('manifest', {}))

        with open(manifest_path, 'r', encoding='utf-8') as f:
            manifest = yaml.load(f, Loader=ManifestLoader)

        for field in REQUIRED_MANIFEST_FIELDS:
            if field not in manifest:
                raise ValueError(f"插件清单缺少必填字段: {field}")

        self._validate_manifest(manifest)
        if signature is not None:
            with self._cache_lock:
                self._put_bounded_cache(
                    self._manifest_cache,
                    manifest_path,
                    {
                        'signature': signature,
                        'manifest': copy.deepcopy(manifest),
                    },
                    MAX_MANIFEST_CACHE_ENTRIES,
                )
        return manifest

    def _validate_manifest(self, manifest: Dict):
        """全量校验清单声明：权限、事件、节点动作、前端、路由、调度与网络出口等。"""
        plugin_id = validate_plugin_id(manifest['id'])
        api_v2 = manifest.get('api_version') == 2

        group = manifest.get('group')
        if group is not None:
            group_value = str(group).strip()
            if group_value and group_value not in MANIFEST_GROUP_WHITELIST:
                raise ValueError(
                    f"无效的插件分组声明: {group_value}，允许值: {', '.join(sorted(MANIFEST_GROUP_WHITELIST))}"
                )

        if not api_v2:
            raise ValueError("内置插件必须使用 api_version: 2")
        if str(manifest.get('sdk_version') or '').strip() not in {'^3.0', '^4.0'}:
            raise ValueError("api_version: 2 插件必须声明 sdk_version: ^4.0（过渡期接受 ^3.0）")
        data_contract = normalize_api_v2_data_contract(manifest)
        guard_contract = normalize_api_v2_guard_contract(manifest, plugin_id=plugin_id)
        from src.apps.plugin.core.plugin_cache import validate_sensitive_cache_encryption
        from src.apps.plugin.core.retired_contracts import normalize_retired_contracts
        from src.apps.core.modules.registry import default_module_registry

        # 退役接替声明必须在加载期通过结构校验，避免升级清理在启动阶段才暴露非法数据。
        normalize_retired_contracts(manifest)

        validate_sensitive_cache_encryption(data_contract.cache_namespaces)

        service_registry = default_module_registry.plugin_service_registry()
        for grant in data_contract.system_operations:
            if service_registry.get(grant.service, grant.operation) is None:
                raise ValueError(
                    f"插件声明了不存在的系统服务操作: {grant.service}.{grant.operation}"
                )

        from src.apps.plugin.core.default_role_grants import normalize_default_role_grants

        normalize_default_role_grants(plugin_id, manifest.get('default_role_grants'))

        permissions = get_manifest_permission_names(manifest)
        for perm in permissions:
            if perm == '*':
                continue
            if perm.startswith('file.path:'):
                path_value = perm[len('file.path:'):].strip()
                if not path_value:
                    raise ValueError(f"无效的路径权限声明: {perm}")
                if not os.path.isabs(path_value):
                    raise ValueError(f"路径权限必须使用绝对路径: {perm}")
                continue
            if not is_known_plugin_permission(perm) and perm not in VALID_PERMISSIONS and not perm.endswith('.*'):
                raise ValueError(f"无效的权限声明: {perm}")

        missing_declarations = get_missing_permission_requirement_declarations(manifest)
        if missing_declarations:
            missing_names = ', '.join(item['permission'] for item in missing_declarations)
            raise ValueError(f"插件权限缺少用途或影响声明: {missing_names}")

        guard_requirements = (
            ("plugin.guard.kind", guard_contract.kinds),
            ("plugin.guard.scope", guard_contract.scopes),
            ("plugin.guard.reviewer_source", guard_contract.reviewer_sources),
            ("plugin.guard.assessor", guard_contract.assessors),
            ("plugin.guard.backend", (guard_contract.approval_backend,) if guard_contract.approval_backend else ()),
            ("plugin.guard.events", guard_contract.event_subscriptions),
        )
        for permission, declarations in guard_requirements:
            if declarations and permission not in permissions:
                raise ValueError(f"插件声明 guard 扩展时必须同时声明 {permission} 权限")

        if manifest.get('disable_sandbox', False) and 'sandbox.disable' not in permissions:
            raise ValueError("插件声明 disable_sandbox 时必须同时声明 sandbox.disable 权限")

        events = manifest.get('events', [])
        if events and 'event.subscribe' not in permissions and 'event.*' not in permissions and '*' not in permissions:
            raise ValueError("插件声明 events 时必须同时声明 event.subscribe 权限")
        for event in events:
            if isinstance(event, dict):
                name = event.get('name', '')
            else:
                name = event
            if not name or (':' not in name and '.' not in name):
                raise ValueError(f"无效的事件名: {name}，格式应为 'namespace:name' 或 'namespace.name'")

        node_actions = manifest.get('node_actions', [])
        if node_actions and 'node.action' not in permissions and 'node.*' not in permissions and '*' not in permissions:
            raise ValueError("插件声明 node_actions 时必须同时声明 node.action 权限")
        validate_plugin_node_channel_policy(node_actions)
        for action in node_actions:
            if isinstance(action, dict):
                name = action.get('name', '')
                direction = str(action.get('direction') or 'node_to_panel')
                handler_name = action.get('handler')
                if action.get('guarded_input') is not None:
                    from src.apps.plugin.core.guarded_artifact_input_delivery import normalize_guarded_input_spec
                    normalize_guarded_input_spec(action['guarded_input'],name,direction,action.get('needs_signature'),permissions)
                if action.get('needs_signature') and 'node.action.critical' not in permissions:
                    raise ValueError(f"节点动作 {name} 需要签名时必须声明 node.action.critical 权限")
            else:
                name = action
                direction = 'node_to_panel'
                handler_name = None
            if not name:
                raise ValueError(f"无效的节点动作名: {name}")
            if direction not in {'panel_to_node', 'node_to_panel', 'bidirectional'}:
                raise ValueError(f"节点动作 {name} direction 非法: {direction}")
            if direction in {'node_to_panel', 'bidirectional'} and not handler_name:
                raise ValueError(f"节点回传动作 {name} 必须声明 handler")
            if direction == 'panel_to_node' and handler_name:
                raise ValueError(f"Panel 下发动作 {name} 不得声明 handler")

        frontend = manifest.get('frontend', [])
        for comp in frontend:
            if not isinstance(comp, dict):
                raise ValueError(f"无效的前端组件定义: {comp}")
            comp_type = comp.get('type', 'widget')
            required = (
                'frontend.page' if comp_type == 'page'
                else 'frontend.dashboard' if comp_type == 'dashboard'
                else 'frontend.widget' if comp_type == 'widget'
                else 'frontend.page' if comp_type == 'menu_item'
                else 'frontend.component'
            )
            if not self._manifest_has_permission(permissions, required):
                raise ValueError(f"前端组件 {comp.get('name', '')} 需要声明 {required} 权限")
            entry_file = comp.get('entry', '')
            if comp_type not in ('menu_item', 'app_bar') or entry_file:
                normalize_frontend_entry_file(entry_file)
            if comp_type == 'menu_item' and not comp.get('route'):
                raise ValueError(f"菜单项 {comp.get('name', '')} 必须声明 route")
            if comp_type == 'dashboard':
                normalize_dashboard_definition(comp.get('dashboard') or {})
            normalize_frontend_dependencies(comp.get('frontend_dependencies') or comp.get('dependencies'))
            normalize_frontend_asset_files(comp.get('styles'), ('.css',))
            # 宿主前端运行时会拒绝加载插件额外脚本资源（安全策略：禁止插件注入独立
            # JS，页面逻辑必须留在 .vue 入口内），清单校验同样拒绝，避免违规声明
            # 直到浏览器加载页面才暴露为加载失败。
            if comp.get('scripts'):
                raise ValueError(
                    f"前端组件 {comp.get('name', '')} 不允许声明 scripts 额外脚本资源"
                )

        if manifest.get('config_entry'):
            if not self._manifest_has_permission(permissions, 'frontend.component'):
                raise ValueError("插件声明 config_entry 时必须声明 frontend.component 权限")
            normalize_config_entry_definition(
                plugin_id,
                manifest.get('config_entry'),
                manifest.get('name', plugin_id),
            )

        host_slots = manifest.get('host_slots', [])
        if host_slots:
            if not self._manifest_has_permission(permissions, 'frontend.component'):
                raise ValueError("插件声明 host_slots 时必须声明 frontend.component 权限")
            try:
                normalize_host_slot_entries(plugin_id, host_slots)
            except InvalidHostSlotContribution as exc:
                raise ValueError(str(exc)) from exc

        normalize_plugin_agreements(manifest.get('agreements', []))

        normalize_plugin_dependencies(plugin_id, manifest.get('dependencies', []))

        manifest['docs'] = normalize_plugin_docs_definitions(
            plugin_id,
            manifest.get('docs'),
        )

        storage = manifest.get('storage')
        if storage is not None:
            if not isinstance(storage, dict):
                raise ValueError("插件 storage 必须是对象")
            allowed_storage_keys = {
                'bucket_quota_bytes',
                'max_object_bytes',
                'allowed_content_types',
                'retention_days',
            }
            unknown_storage_keys = set(storage.keys()) - allowed_storage_keys
            if unknown_storage_keys:
                raise ValueError(f"storage 包含未知字段: {', '.join(sorted(unknown_storage_keys))}")
            if not (
                self._manifest_has_permission(permissions, 'plugin.storage.read')
                or self._manifest_has_permission(permissions, 'plugin.storage.write')
                or self._manifest_has_permission(permissions, 'plugin.storage.delete')
            ):
                raise ValueError("插件声明 storage 时必须声明 plugin.storage.* 权限")
            quota = StorageQuotaConfig(
                bucket_quota_bytes=StorageQuotaConfig.parse_bucket_quota(storage),
                max_object_bytes=int(storage.get('max_object_bytes') or 0),
                allowed_content_types=tuple(
                    str(item or '').strip()
                    for item in storage.get('allowed_content_types') or []
                    if str(item or '').strip()
                ),
                retention_days=int(storage.get('retention_days') or 0),
            )
            manifest['storage'] = {
                **({'bucket_quota_bytes': quota.bucket_quota_bytes} if quota.bucket_quota_bytes is not None else {}),
                'max_object_bytes': quota.max_object_bytes,
                'allowed_content_types': list(quota.allowed_content_types),
                'retention_days': quota.retention_days,
            }

        telemetry_access = manifest.get('telemetry_access') or []
        if telemetry_access:
            if not self._manifest_has_permission(permissions, 'plugin.telemetry.read'):
                raise ValueError("插件声明 telemetry_access 时必须声明 plugin.telemetry.read 权限")
            if not isinstance(telemetry_access, list):
                raise ValueError("插件 telemetry_access 必须是列表")
            seen_super_tables = set()
            normalized_telemetry = []
            for item in telemetry_access:
                if not isinstance(item, dict):
                    raise ValueError(f"无效的 telemetry_access 定义: {item}")
                unknown_keys = set(item.keys()) - {'super_table', 'scope'}
                if unknown_keys:
                    raise ValueError(f"telemetry_access 包含未知字段: {', '.join(sorted(unknown_keys))}")
                spec = TelemetryAccessSpec(
                    super_table=str(item.get('super_table') or '').strip(),
                    scope=str(item.get('scope') or '').strip(),
                )
                if spec.super_table not in TELEMETRY_SUPER_TABLES:
                    raise ValueError(f"未知 telemetry super_table: {spec.super_table}")
                if spec.super_table in seen_super_tables:
                    raise ValueError(f"重复 telemetry super_table: {spec.super_table}")
                seen_super_tables.add(spec.super_table)
                normalized_telemetry.append({'super_table': spec.super_table, 'scope': spec.scope})
            manifest['telemetry_access'] = normalized_telemetry

        telemetry_write = manifest.get('telemetry_write') or []
        if telemetry_write:
            if not self._manifest_has_permission(permissions, 'plugin.telemetry.write'):
                raise ValueError('插件声明 telemetry_write 时必须声明 plugin.telemetry.write 权限')
            if not isinstance(telemetry_write, list):
                raise ValueError('插件 telemetry_write 必须是列表')
            streams: set[str] = set()
            normalized_write: list[dict[str, str]] = []
            for item in telemetry_write:
                if not isinstance(item, dict):
                    raise ValueError(f'无效的 telemetry_write 定义: {item}')
                unknown_keys = set(item.keys()) - {'stream'}
                if unknown_keys:
                    raise ValueError(f"telemetry_write 包含未知字段: {', '.join(sorted(unknown_keys))}")
                stream = str(item.get('stream') or '').strip()
                if not stream or not PLUGIN_CALLABLE_NAME_PATTERN.match(stream):
                    raise ValueError(f'无效 telemetry_write stream: {stream}')
                if stream in streams:
                    raise ValueError(f'重复 telemetry_write stream: {stream}')
                streams.add(stream)
                normalized_write.append({'stream': stream})
            manifest['telemetry_write'] = normalized_write

        test_placement = manifest.get('test_placement')
        if test_placement is not None and test_placement != 'plugin_only':
            raise ValueError('test_placement 仅支持 plugin_only')

        scheduler_jobs = manifest.get('scheduler_jobs') or []
        if scheduler_jobs:
            if not self._manifest_has_permission(permissions, 'plugin.scheduler.register'):
                raise ValueError("插件声明 scheduler_jobs 时必须声明 plugin.scheduler.register 权限")
            if not self._manifest_has_permission(permissions, 'worker.enqueue'):
                raise ValueError("插件声明 scheduler_jobs 时必须声明 worker.enqueue 权限")
            if not isinstance(scheduler_jobs, list):
                raise ValueError("插件 scheduler_jobs 必须是列表")
            normalized_jobs = []
            for item in scheduler_jobs:
                if not isinstance(item, dict):
                    raise ValueError(f"无效的 scheduler_jobs 定义: {item}")
                unknown_keys = set(item.keys()) - {'id', 'schedule', 'task_type', 'payload', 'single_instance'}
                if unknown_keys:
                    raise ValueError(f"scheduler_jobs 包含未知字段: {', '.join(sorted(unknown_keys))}")
                schedule = item.get('schedule') or {}
                if not isinstance(schedule, dict):
                    raise ValueError("scheduler_jobs.schedule 必须是对象")
                unknown_schedule_keys = set(schedule.keys()) - {'interval_seconds', 'cron'}
                if unknown_schedule_keys:
                    raise ValueError(f"scheduler_jobs.schedule 包含未知字段: {', '.join(sorted(unknown_schedule_keys))}")
                has_interval = schedule.get('interval_seconds') is not None
                has_cron = schedule.get('cron') is not None
                if has_interval == has_cron:
                    raise ValueError("scheduler_jobs.schedule 必须且只能声明 interval_seconds 或 cron")
                normalized_schedule = {}
                if has_interval:
                    interval_seconds = int(schedule.get('interval_seconds') or 0)
                    if interval_seconds < 1:
                        raise ValueError("scheduler_jobs.schedule.interval_seconds 必须为正数")
                    normalized_schedule['interval_seconds'] = interval_seconds
                else:
                    cron = schedule.get('cron') or {}
                    if not isinstance(cron, dict):
                        raise ValueError("scheduler_jobs.schedule.cron 必须是对象")
                    unknown_cron_keys = set(cron.keys()) - {'hour', 'minute', 'day_of_week'}
                    if unknown_cron_keys:
                        raise ValueError(f"scheduler_jobs.schedule.cron 包含未知字段: {', '.join(sorted(unknown_cron_keys))}")
                    normalized_schedule['cron'] = {
                        'hour': str(cron.get('hour') or '*'),
                        'minute': str(cron.get('minute') or '0'),
                        'day_of_week': str(cron.get('day_of_week') or '*'),
                    }
                job_id = normalize_plugin_callable_name(item.get('id'), 'scheduler_jobs.id')
                task_type = normalize_plugin_callable_name(item.get('task_type'), 'scheduler_jobs.task_type')
                payload = item.get('payload') or {}
                if not isinstance(payload, dict):
                    raise ValueError("scheduler_jobs.payload 必须是对象")
                normalized_jobs.append({
                    'id': job_id,
                    'schedule': normalized_schedule,
                    'task_type': task_type,
                    'payload': payload,
                    'single_instance': bool(item.get('single_instance', True)),
                })
            manifest['scheduler_jobs'] = normalized_jobs

        network = manifest.get('network') or {}
        if network:
            if not isinstance(network, dict):
                raise ValueError("插件 network 必须是对象")
            if not any(self._manifest_has_permission(permissions, code) for code in ('network.access', 'plugin.source.archive.create')):
                raise ValueError("插件声明 network 时必须声明对应网络能力权限")
            egress_items = network.get('egress') or []
            if not isinstance(egress_items, list):
                raise ValueError("插件 network.egress 必须是列表")
            seen_egress_names = set()
            for item in egress_items:
                if not isinstance(item, dict):
                    raise ValueError(f"无效的网络出口定义: {item}")
                name = normalize_plugin_callable_name(item.get('name'), 'network.egress.name')
                if name in seen_egress_names:
                    raise ValueError(f"重复的网络出口名称: {name}")
                seen_egress_names.add(name)
                schemes = item.get('schemes') or ['https']
                hosts = item.get('hosts') or []
                methods = item.get('methods') or ['GET', 'POST']
                ports = item.get('ports') or []
                if isinstance(schemes, str):
                    schemes = [schemes]
                if isinstance(hosts, str):
                    hosts = [hosts]
                if isinstance(methods, str):
                    methods = [methods]
                if isinstance(ports, int):
                    ports = [ports]
                allowed_schemes = ('http', 'https', 'ssh') if self._manifest_has_permission(permissions, 'plugin.source.archive.create') else ('http', 'https')
                if not isinstance(schemes, list) or any(str(s).lower() not in allowed_schemes for s in schemes):
                    raise ValueError(f"网络出口 {name} schemes 包含未授权协议")
                if not hosts or not isinstance(hosts, list) or any(not str(h).strip() for h in hosts):
                    raise ValueError(f"网络出口 {name} 必须声明 hosts")
                if not isinstance(methods, list) or any(not str(m).strip() for m in methods):
                    raise ValueError(f"网络出口 {name} 必须声明 methods")
                if ports and (
                    not isinstance(ports, list)
                    or any(
                        isinstance(port, bool)
                        or not isinstance(port, int)
                        or not 0 < port <= 65535
                        for port in ports
                    )
                ):
                    raise ValueError(
                        f"网络出口 {name} ports 必须是 1..65535 的整数列表"
                    )
                allow_private_network = item.get('allow_private_network', False)
                if not isinstance(allow_private_network, bool):
                    raise ValueError(
                        f"网络出口 {name} allow_private_network 必须是布尔值"
                    )

        plugin_apis = manifest.get('plugin_apis', [])
        if plugin_apis and not self._manifest_has_permission(permissions, 'plugin.api'):
            raise ValueError("插件声明 plugin_apis 时必须同时声明 plugin.api 权限")
        if not isinstance(plugin_apis, list):
            raise ValueError("插件 plugin_apis 必须是列表")
        for api_def in plugin_apis:
            if not isinstance(api_def, dict):
                raise ValueError(f"无效的插件 API 定义: {api_def}")
            normalize_plugin_callable_name(api_def.get('name'), 'name')
            if not str(api_def.get('handler') or '').strip():
                raise ValueError(f"插件 API {api_def.get('name', '')} 缺少 handler")
            from src.apps.plugin.core.private_bulk_api import normalize_bulk_spec
            for field in ("bulk_request", "bulk_response"):
                if field in api_def:
                    normalize_bulk_spec(api_def[field], response=field == 'bulk_response')


        plugin_hooks = manifest.get('plugin_hooks', [])
        if plugin_hooks and not self._manifest_has_permission(permissions, 'plugin.hook'):
            raise ValueError("插件声明 plugin_hooks 时必须同时声明 plugin.hook 权限")
        if not isinstance(plugin_hooks, list):
            raise ValueError("插件 plugin_hooks 必须是列表")
        for hook_def in plugin_hooks:
            if not isinstance(hook_def, dict):
                raise ValueError(f"无效的插件 Hook 定义: {hook_def}")
            normalize_plugin_callable_name(hook_def.get('name'), 'name')
            if not str(hook_def.get('handler') or '').strip():
                raise ValueError(f"插件 Hook {hook_def.get('name', '')} 缺少 handler")

        normalize_management_command_definitions(manifest.get('management_commands'))

        api_routes = manifest.get('api_routes', [])
        if api_routes and 'api.route' not in permissions and 'api.*' not in permissions and '*' not in permissions:
            raise ValueError("插件声明 api_routes 时必须同时声明 api.route 权限")
        manifest_user_permissions = set()
        for item in (manifest.get('permission_items') or []) + (manifest.get('permissions_defined') or []):
            try:
                raw_permission = str(item.get('permission') or item.get('name') or '').strip()
                if raw_permission:
                    manifest_user_permissions.add(raw_permission)
                manifest_user_permissions.add(normalize_permission_name(plugin_id, raw_permission))
            except Exception as exc:
                Log.warning(f"[PluginLoader] 插件 {plugin_id} 权限定义归一化失败，已跳过: {exc}")
        for route in api_routes:
            if not isinstance(route, dict):
                raise ValueError(f"无效的API路由定义: {route}")
            authentication = str(route.get('authentication') or 'user').strip()
            if authentication not in {'user', 'signed_webhook'}:
                raise ValueError(f"API路由 authentication 非法: {authentication}")
            download_stream=route.get('download_stream',False)
            if type(download_stream) is not bool:
                raise ValueError('download_stream requires boolean declaration')
            if download_stream and ('api.route.download_stream' not in permissions or authentication!='user' or route.get('methods')!=['GET'] or not route.get('required_permission') or '<path:' in str(route.get('path',''))):
                raise ValueError('download_stream must declare approved authenticated GET resource route')
            admission_class = str(route.get('admission_class') or 'standard').strip().lower()
            if admission_class not in {'standard', 'heavy'}:
                raise ValueError(f"API路由 admission_class 非法: {admission_class}")
            if authentication == 'signed_webhook':
                if 'api.route.signed_webhook' not in permissions:
                    raise ValueError("强签名 Webhook 路由必须显式声明 api.route.signed_webhook 权限")
                methods = route.get('methods') or ['GET']
                normalized_methods = [str(method or '').upper() for method in methods] if isinstance(methods, list) else []
                if normalized_methods != ['POST']:
                    raise ValueError("强签名 Webhook 路由仅允许 POST")
                if str(route.get('required_permission') or '').strip():
                    raise ValueError("强签名 Webhook 路由不得声明 required_permission")
                max_body_bytes = route.get('max_body_bytes')
                if (
                    not isinstance(max_body_bytes, int)
                    or isinstance(max_body_bytes, bool)
                    or not 0 < max_body_bytes <= 10 * 1024 * 1024
                ):
                    raise ValueError("强签名 Webhook 路由必须声明 1..10485760 的 max_body_bytes")
                verifier = route.get('webhook_verifier')
                if not callable(verifier) and not str(verifier or '').strip():
                    raise ValueError("强签名 Webhook 路由必须声明 webhook_verifier")
            required_permission = route.get('required_permission')
            if required_permission:
                if required_permission in {'allowAny', 'authenticated'}:
                    continue
                if required_permission in manifest_user_permissions:
                    continue
                known_plugin_perm = is_known_plugin_permission(required_permission) or required_permission in VALID_PERMISSIONS or required_permission.endswith('.*')
                known_user_perm = PermissionCode.objects.filter(code=required_permission, active=True).exists()
                # Core modules (apps/<module>/permissions.py) declare permission
                # codes like `managePlugins`. Accept those too so manifests that
                # reuse a core permission validate even on a fresh/unseeded DB.
                if not known_plugin_perm and not known_user_perm:
                    try:
                        from src.apps.core.modules.registry import default_module_registry
                        known_user_perm = required_permission in (default_module_registry.permission_codes() or [])
                    except Exception as exc:
                        Log.debug(f"[PluginLoader] 读取系统权限注册表失败，无法校验 {required_permission}: {exc}")
                if not known_plugin_perm and not known_user_perm:
                    raise ValueError(f"无效的API路由用户权限: {required_permission}")

        self._validate_permission_presets(manifest, permissions, plugin_id)
        validate_manifest_definitions(plugin_id, permissions, manifest)

        cluster_actions = manifest.get("cluster_actions", [])
        if cluster_actions:
            if not self._manifest_has_permission(permissions, 'cluster.action.execute'):
                raise ValueError("插件声明 cluster_actions 时必须同时声明 cluster.action.execute 权限")
            for action in cluster_actions:
                if not isinstance(action, dict):
                    raise ValueError(f"无效的集群动作定义: {action}")
                provider_class = action.get("provider_class", "")
                if not provider_class.startswith(f"{plugin_id}.backend."):
                    raise ValueError(f"cluster_actions: provider_class 必须以 {plugin_id}.backend. 开头")
                action_id = action.get("action_id", "")
                if not action_id.startswith(f"{plugin_id}."):
                    raise ValueError(f"cluster_actions: action_id 必须以 {plugin_id}. 开头")

        self._validate_websocket_routes(manifest, permissions, plugin_id)
        if 'gateway_services' in manifest:
            gateway_specs = parse_gateway_services(manifest.get('gateway_services'))
            validate_gateway_service_bindings(gateway_specs, permissions=permissions)
            manifest['gateway_services'] = serialize_gateway_services(gateway_specs)

    def _validate_permission_presets(self, manifest: dict[str, object], permissions: list[str], plugin_id: str) -> None:
        """校验插件声明的角色权限预设。"""
        presets = manifest.get('permission_presets')
        if presets is None:
            return
        if not isinstance(presets, Sequence) or isinstance(presets, str):
            raise ValueError("插件 permission_presets 必须是列表")
        if presets and not self._manifest_has_permission(permissions, 'permission.define'):
            raise ValueError("插件声明 permission_presets 时必须同时声明 permission.define 权限")

        manifest_user_permissions = self._manifest_user_permissions(manifest, plugin_id)
        plugin_prefix = f"plugin.{plugin_id}."
        seen_keys: set[str] = set()
        for preset in presets:
            if not isinstance(preset, Mapping):
                raise ValueError(f"无效的角色权限预设定义: {preset}")
            key = str(preset.get('key') or preset.get('id') or '').strip()
            if not key:
                raise ValueError("角色权限预设缺少 key")
            full_key = key if key.startswith('plugin.') else f"{plugin_prefix}{key}"
            if not full_key.startswith(plugin_prefix):
                raise ValueError(f"角色权限预设 key 必须位于 {plugin_prefix} 命名空间")
            if full_key in seen_keys:
                raise ValueError(f"角色权限预设 key 重复: {full_key}")
            seen_keys.add(full_key)
            if not self._has_preset_title(preset):
                raise ValueError(f"角色权限预设 {key} 缺少 title 或 title_key")

            preset_permissions = self._preset_string_list(preset.get('permissions') or preset.get('permission_codes'))
            preset_prefixes = self._preset_string_list(preset.get('permission_prefixes') or preset.get('prefixes'))
            risk_levels = self._preset_string_list(preset.get('risk_levels'))
            if not preset_permissions and not preset_prefixes and not risk_levels:
                raise ValueError(f"角色权限预设 {key} 必须声明 permissions、permission_prefixes 或 risk_levels")

            for permission in preset_permissions:
                normalized = normalize_permission_name(plugin_id, permission)
                if normalized not in manifest_user_permissions:
                    raise ValueError(f"角色权限预设 {key} 引用了未声明的插件权限: {permission}")

            for prefix in preset_prefixes:
                normalized_prefix = prefix if prefix.startswith('plugin.') else f"{plugin_prefix}{prefix}"
                if not normalized_prefix.startswith(plugin_prefix):
                    raise ValueError(f"角色权限预设 {key} 的权限前缀必须位于 {plugin_prefix} 命名空间")
                if not any(item.startswith(normalized_prefix) for item in manifest_user_permissions):
                    raise ValueError(f"角色权限预设 {key} 的权限前缀没有匹配已声明插件权限: {prefix}")

            invalid_risks = [item for item in risk_levels if item not in {'read', 'write', 'admin', 'danger'}]
            if invalid_risks:
                raise ValueError(f"角色权限预设 {key} 包含无效风险等级: {', '.join(invalid_risks)}")

    def _manifest_user_permissions(self, manifest: Mapping[str, object], plugin_id: str) -> set[str]:
        """读取当前插件声明的用户权限编码。"""
        result: set[str] = set()
        raw_items = []
        permission_items = manifest.get('permission_items')
        permissions_defined = manifest.get('permissions_defined')
        if isinstance(permission_items, Sequence) and not isinstance(permission_items, str):
            raw_items.extend(permission_items)
        if isinstance(permissions_defined, Sequence) and not isinstance(permissions_defined, str):
            raw_items.extend(permissions_defined)
        for item in raw_items:
            if not isinstance(item, Mapping):
                continue
            raw_permission = str(item.get('permission') or item.get('name') or '').strip()
            if not raw_permission:
                continue
            result.add(raw_permission)
            result.add(normalize_permission_name(plugin_id, raw_permission))
        return result

    def _preset_string_list(self, value: object) -> tuple[str, ...]:
        """读取角色权限预设中的字符串列表字段。"""
        if isinstance(value, str):
            return (value.strip(),) if value.strip() else ()
        if not isinstance(value, Sequence):
            return ()
        result: list[str] = []
        for item in value:
            if isinstance(item, str) and item.strip():
                result.append(item.strip())
        return tuple(result)

    def _has_preset_title(self, preset: Mapping[str, object]) -> bool:
        """检查角色权限预设是否声明了可展示标题。"""
        for field in ('title', 'title_key', 'label', 'label_key'):
            value = preset.get(field)
            if isinstance(value, str) and value.strip():
                return True
            if isinstance(value, Mapping) and any(isinstance(item, str) and item.strip() for item in value.values()):
                return True
        return False

    def _validate_websocket_routes(self, manifest: Dict, permissions: List[str], plugin_id: str):
        """校验并规范化 WebSocket 路由声明（path/consumer/权限/资源作用域）。"""
        websocket_routes = manifest.get('websocket_routes')
        if websocket_routes is None:
            return
        if not isinstance(websocket_routes, list):
            raise ValueError("插件 websocket_routes 必须是列表")
        if not self._manifest_has_permission(permissions, 'ws.route'):
            raise ValueError("插件声明 websocket_routes 时必须同时声明 ws.route 权限")

        manifest_user_permissions = set()
        for item in (manifest.get('permission_items') or []) + (manifest.get('permissions_defined') or []):
            try:
                raw_permission = str(item.get('permission') or item.get('name') or '').strip()
                if raw_permission:
                    manifest_user_permissions.add(raw_permission)
                manifest_user_permissions.add(normalize_permission_name(plugin_id, raw_permission))
            except Exception as exc:
                Log.warning(f"[PluginLoader] 插件 {plugin_id} WebSocket 权限定义归一化失败，已跳过: {exc}")

        normalized = []
        for index, route in enumerate(websocket_routes):
            if not isinstance(route, dict):
                raise ValueError(f"无效的WebSocket路由定义: {route}")

            path = str(route.get('path') or '').strip()
            if not path:
                raise ValueError(f"WebSocket路由 {index} 缺少 path")
            if os.path.isabs(path):
                raise ValueError(f"WebSocket路由 path 不能使用绝对路径: {path}")
            if '..' in path.split('/'):
                raise ValueError(f"WebSocket路由 path 不能包含 .. 路径遍历: {path}")

            raw_consumer = route.get('consumer')
            # Hook 声明的 consumer 直接是 callable（class）；只有 manifest 字符串形式才要求 backend. 前缀。
            if callable(raw_consumer):
                try:
                    consumer = raw_consumer.__name__ or 'callable'
                except AttributeError:
                    consumer = 'callable'
            else:
                consumer = str(raw_consumer or '').strip()
                if not consumer:
                    raise ValueError(f"WebSocket路由 {path} 缺少 consumer")
                if not consumer.startswith('backend.'):
                    raise ValueError(f"WebSocket路由 {path} 的 consumer 必须以 backend. 开头: {consumer}")

            required_permission = str(route.get('required_permission') or '').strip()
            if not required_permission:
                raise ValueError(f"WebSocket路由 {path} 缺少 required_permission")
            if required_permission == 'allowAny':
                pass
            elif required_permission in manifest_user_permissions:
                pass
            else:
                known_plugin_perm = (
                    is_known_plugin_permission(required_permission)
                    or required_permission in VALID_PERMISSIONS
                    or required_permission.endswith('.*')
                )
                known_user_perm = PermissionCode.objects.filter(
                    code=required_permission, active=True
                ).exists()
                # Accept core module permission codes (apps/<module>/permissions.py)
                # so manifests validate even on a fresh/unseeded DB.
                if not known_plugin_perm and not known_user_perm:
                    try:
                        from src.apps.core.modules.registry import default_module_registry
                        known_user_perm = required_permission in (default_module_registry.permission_codes() or [])
                    except Exception as exc:
                        Log.debug(f"[PluginLoader] 读取系统权限注册表失败，无法校验 {required_permission}: {exc}")
                if not known_plugin_perm and not known_user_perm:
                    raise ValueError(f"无效的WebSocket路由用户权限: {required_permission}")

            resource_scope = str(route.get('resource_scope') or '').strip()
            if resource_scope and resource_scope not in ('node', 'node_group'):
                raise ValueError(
                    f"WebSocket路由 {path} 的 resource_scope 只允许 node 或 node_group: {resource_scope}"
                )
            resource_param = str(route.get('resource_param') or '').strip()

            normalized.append({
                'path': path,
                'consumer': consumer,
                'required_permission': required_permission,
                'resource_scope': resource_scope,
                'resource_param': resource_param,
            })

        manifest['websocket_routes'] = normalized

    def _manifest_has_permission(self, permissions: List[str], permission: str) -> bool:
        """判断权限集合是否覆盖目标权限（支持 * 与 .* 通配）。"""
        if '*' in permissions or permission in permissions:
            return True
        return any(item.endswith('.*') and permission.startswith(item[:-1]) for item in permissions)

    @_serialize_plugin_modules
    def load_plugin(
        self,
        plugin_dir: str,
        sandbox_disabled: bool = False,
        permissions_override: Optional[List[str]] = None,
        approved_capability_ids: Optional[List[str]] = None,
        apply_retirement: bool = False,
    ) -> BasePlugin:
        """加载插件：清单校验、沙箱检查、数据迁移、模块导入与注册，失败时整体回滚。"""
        started = time.perf_counter()
        manifest = self.load_manifest(plugin_dir)
        plugin_id = manifest['id']

        if manifest_disables_sandbox(manifest):
            sandbox_disabled = True

        execution_timeout_seconds = manifest_execution_timeout_seconds(manifest)
        sandbox_singleton = PluginSandbox()
        if execution_timeout_seconds is None:
            sandbox_singleton.reset_timeout(plugin_id)
        else:
            sandbox_singleton.set_timeout(plugin_id, execution_timeout_seconds)

        permissions = list(permissions_override) if permissions_override is not None else get_manifest_permission_names(manifest)

        if sandbox_disabled:
            Log.warning(f"[PluginLoader] 插件 {plugin_id} 已声明禁用沙箱，将以无沙箱模式加载")
        else:
            sandbox = PluginSandbox()
            warnings = sandbox.validate_plugin_code(plugin_dir, permissions)
            if warnings:
                for w in warnings:
                    Log.debug(f"[PluginLoader] 插件 {plugin_id} 代码检查: {w}")
                raise ValueError(f"插件 {plugin_id} 包含沙箱禁止的代码: {'; '.join(warnings[:5])}")

        scanned = time.perf_counter()
        if migrate_plugin_data(plugin_dir, plugin_id):
            Log.info(f"[PluginLoader] 插件 {plugin_id} 旧数据已自动迁移")
        requirements_path = os.path.join(plugin_dir, 'requirements.txt')
        if os.path.isfile(requirements_path):
            self._setup_plugin_venv(plugin_id, plugin_dir)

        prepared = time.perf_counter()
        backend_dir = os.path.join(plugin_dir, 'backend')
        try:
            plugin_class = self._find_plugin_class(plugin_id, backend_dir, manifest, sandbox_disabled, permissions)
        except PluginModuleLoadError:
            self._loaded_plugins.pop(plugin_id, None)
            raise

        if plugin_class is None:
            raise ValueError(f"插件 {plugin_id} 未找到 BasePlugin 子类")

        try:
            hook_defs = plugin_class._hook_definitions
        except AttributeError:
            hook_defs = None
        if hook_defs is not None and isinstance(hook_defs, HookDefinitions) and not hook_defs.is_empty():
            manifest = HookRegistry.merge_with_yaml(hook_defs, manifest, plugin_id)
            Log.debug(f"[PluginLoader] 插件 {plugin_id} 已从 Python Hook 注册表合并 {hook_defs.count()} 个 Hook 声明")

        if apply_retirement or (manifest.get("agent_tools") and approved_capability_ids is not None):
            from src.apps.plugin.core.manager import plugin_manager

            plugin_manager._assert_effective_manifest_approvals(plugin_id, manifest)

        event_bus = EventBus()
        registry = PluginRegistry()
        dependencies = normalize_plugin_dependencies(plugin_id, manifest.get('dependencies', []))

        context = PluginContext(
            plugin_id=plugin_id,
            event_bus=event_bus,
            registry=registry,
            permissions=permissions,
            plugin_dir=plugin_dir,
            sandbox_disabled=sandbox_disabled,
            capability_set=build_runtime_capability_set(
                plugin_id,
                manifest,
                permissions,
                approved_capability_ids=approved_capability_ids or (),
            ),
        )
        context.manifest = manifest
        if 'file.write' in permissions or 'file.read' in permissions:
            from src.apps.plugin.core.file_paths import check_data_dir
            check_data_dir(plugin_id).parent.mkdir(parents=True, exist_ok=True)
        if context.capability_set.storage_quota is not None:
            from src.apps.plugin.core.port_adapters import StoragePortAdapter

            context.storage = StoragePortAdapter(
                plugin_id,
                plugin_dir,
                quota_config=context.capability_set.storage_quota,
            )

        plugin_instance = plugin_class()
        plugin_instance.plugin_id = plugin_id
        plugin_instance.plugin_name = manifest['name']
        plugin_instance.version = manifest['version']
        plugin_instance.author = manifest.get('author', '')
        plugin_instance.description = manifest.get('description', '')
        from src.apps.plugin.core.worker_port import ensure_plugin_worker_port
        ensure_plugin_worker_port(plugin_instance, context)
        plugin_instance.set_context(context)

        gateway_specs_loaded = parse_gateway_services(manifest.get('gateway_services'))
        if gateway_specs_loaded:
            if isinstance(plugin_instance, (SdkPluginAdapter, PluginServiceAdapter)):
                registered_authorizers = plugin_instance.registered_gateway_authorizer_names()
            else:
                registered_authorizers = ()
            validate_gateway_service_bindings(
                gateway_specs_loaded,
                permissions=permissions,
                registered_authorizers=registered_authorizers,
            )

        from src.apps.plugin.core.database import register_api_v2_models

        try:
            imported = time.perf_counter()
            models = register_api_v2_models(plugin_id, manifest.get("database_models", []))
            if apply_retirement:
                from src.apps.plugin.core.retired_contracts import apply_retired_contracts, discover_retired_contracts

                contracts = discover_retired_contracts(plugin_dir)
                cleanup = apply_retired_contracts(
                    contracts,
                    target_tables=frozenset(model._meta.db_table for model in models),
                    allow_disabled=True,
                )
                if cleanup.legacy_tables_pending:
                    raise ValueError(f"退役插件仍有 {cleanup.legacy_tables_pending} 张旧表没有迁移目标")
            schema_ready = time.perf_counter()
            self._loaded_plugins[plugin_id] = {
                'ready': False,
                'instance': plugin_instance,
                'manifest': manifest,
                'dir': plugin_dir,
            }
            registry.register_plugin(plugin_instance, context)
            registry.register_plugin_dependencies(plugin_id, dependencies)
            self._register_manifest_callables(plugin_instance, manifest)
            # Compile only after the manifest has merged Python declarations and
            # the exact API handlers are registered. Never read rules from an
            # invocation or a plugin-supplied runtime metadata dict.
            from src.apps.plugin.core.realtime_stream_policy import compile_effective_stream_policies
            context._stream_authorization = compile_effective_stream_policies(
                plugin_id, manifest, effective_permissions=frozenset(context.permissions),
                registered_api_names=frozenset(registry.get_all_plugin_apis().get(plugin_id, {})),
            )
            if approved_capability_ids is not None:
                from src.apps.plugin.core.realtime_stream_contract import persist_stream_contract

                persist_stream_contract(context._stream_authorization)
            if sandbox_disabled:
                plugin_instance.on_load()
            else:
                sandbox = PluginSandbox()
                sandbox.execute_safe(
                    plugin_id,
                    plugin_instance.on_load,
                    permissions=permissions,
                    plugin_dir=plugin_dir,
                    sandbox_disabled=sandbox_disabled,
                )
            plugin_instance._auto_subscribe_hooks()
            initialized = time.perf_counter()
            self._register_from_manifest(plugin_instance, manifest, register_callables=False)
            register_plugin_guard(
                plugin_id,
                manifest,
                plugin_dir=plugin_dir,
                permissions=permissions,
                sandbox_disabled=sandbox_disabled,
                plugin=plugin_instance,
            )
            register_plugin_docs(plugin_id, plugin_dir, manifest.get('docs'))
            self._register_agent_tool_modules(plugin_instance, manifest)
            self._loaded_plugins[plugin_id]['ready'] = True
            finished = time.perf_counter()
            Log.success(
                f"[PluginLoader] 插件 {plugin_id} ({manifest['name']} v{manifest['version']}) 加载成功 "
                f"{finished - started:.3f}s（检查 {scanned - started:.3f}s，数据与依赖 {prepared - scanned:.3f}s，"
                f"导入 {imported - prepared:.3f}s，表结构 {schema_ready - imported:.3f}s，"
                f"初始化 {initialized - schema_ready:.3f}s，注册 {finished - initialized:.3f}s）"
            )
            # 生命周期事件在加载完全成功后发布（上面任一步失败会走 except 补偿
            # 并整体推翻加载）；载荷只含插件身份，事件机制非阻断。
            _publish_plugin_lifecycle_event(
                'system.plugin_loaded', plugin_id,
                str(manifest.get('version') or ''),
            )
        except Exception as exc:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

            capture_plugin_error_dump(
                plugin_id,
                exc,
                context=PluginDumpContext(phase="plugin.lifecycle", callable_name="load_plugin"),
            )
            # ``on_load`` 可以在登记首个 Worker handler 后失败。若只移除
            # registry 条目，下一次热恢复会把同一插件的遗留 handler 误判为
            # 其他所有者，导致插件和它的 manifest scheduler_jobs 永久无法恢复。
            # 由宿主按 owner 清理，不能依赖失败插件自行执行 cleanup。
            self._unregister_owned_runtime_resources(plugin_id)
            self._loaded_plugins.pop(plugin_id, None)
            unregister_plugin_guard(plugin_id)
            unregister_plugin_docs(plugin_id)
            registry.unregister_plugin(plugin_id)
            # 重载失败时共享注册表仍持有上一代实例与陈旧路由：陈旧 handler
            # 指向已被清空的模块缓存，必须一并注销，否则后续请求命中旧
            # handler 会在延迟导入时因模块缓存缺失而 500。
            from src.apps.plugin.core.manager import plugin_manager
            plugin_manager.registry.unregister_plugin(plugin_id)
            if manifest.get("api_version") == 2:
                from src.apps.plugin.core.database import PluginModelRegistry
                PluginModelRegistry.unregister_plugin(plugin_id)
            raise

        return plugin_instance

    def _find_plugin_class(self, plugin_id: str, backend_dir: str, manifest: Dict,
                           sandbox_disabled: bool = False, permissions: Optional[List[str]] = None) -> Optional[type]:
        """在模块锁保护下查找插件 backend 中的插件类。"""
        with _PLUGIN_MODULE_LOCK, _ModuleLockManager(f'plugins.{plugin_id}.backend'):
            return self._find_plugin_class_locked(plugin_id, backend_dir, manifest, sandbox_disabled, permissions)

    @staticmethod
    def _ensure_plugin_namespace(plugin_id: str, backend_dir: str):
        """确保 plugins.<id> 命名空间包存在并把搜索路径指向 backend 父目录。"""
        root = sys.modules.get('plugins')
        if root is None:
            root = importlib.util.module_from_spec(ModuleSpec('plugins', loader=None, is_package=True))
            sys.modules['plugins'] = root
        try:
            root.__path__
        except AttributeError as exc:
            raise ValueError('plugins 不是可加载插件的包') from exc
        name = f'plugins.{plugin_id}'
        spec = ModuleSpec(name, loader=None, is_package=True)
        spec.submodule_search_locations = [os.path.dirname(os.path.realpath(backend_dir))]
        namespace = sys.modules.get(name)
        if namespace is None:
            # Let Python's import machinery attach the namespace to its parent.
            # The temporary finder answers only the exact, host-resolved name;
            # no broader root search path or reflective parent writes are needed.
            class ExactNamespaceFinder:
                """只应答宿主解析出的确切模块名的临时命名空间查找器。"""

                def find_spec(self, fullname, path=None, target=None):
                    """仅当请求名精确匹配插件命名空间时返回其 ModuleSpec。"""
                    return spec if fullname == name else None

            finder = ExactNamespaceFinder()
            sys.meta_path.insert(0, finder)
            try:
                namespace = importlib.import_module(name)
            finally:
                sys.meta_path.remove(finder)
        else:
            namespace.__path__ = spec.submodule_search_locations
            namespace.__spec__ = spec
        return namespace

    def _find_plugin_class_locked(self, plugin_id: str, backend_dir: str, manifest: Dict,
                                  sandbox_disabled: bool = False, permissions: Optional[List[str]] = None) -> Optional[type]:
        """持锁执行：清旧模块缓存、经沙箱导入 backend/__init__ 并解析插件类。"""
        if not os.path.isdir(backend_dir):
            return None

        namespace = self._ensure_plugin_namespace(plugin_id, backend_dir)

        module_name = f'plugins.{plugin_id}.backend'
        module_prefix = f'{module_name}.'
        namespace.__dict__.pop('backend', None)

        # 重载入口前必须一并淘汰 backend 子模块；否则旧 hooks.py 会被后续
        # 收集再次计入声明，造成模型、路由等注册定义重复。
        for loaded_module_name in tuple(sys.modules):
            if loaded_module_name == module_name or loaded_module_name.startswith(module_prefix):
                del sys.modules[loaded_module_name]
        clear_declared_hooks_for_module(module_name)
        from src.plugin_sdk import guard as guard_sdk
        guard_sdk.clear_registered_handlers(plugin_id)

        init_path = os.path.join(backend_dir, '__init__.py')
        if os.path.isfile(init_path):
            spec = importlib.util.spec_from_file_location(module_name, init_path)
            if spec and spec.loader:
                module = importlib.util.module_from_spec(spec)
                spec._initializing = True
                sys.modules[module_name] = module
                namespace.backend = module
                try:
                    if sandbox_disabled:
                        spec.loader.exec_module(module)
                    else:
                        from src.apps.plugin.core.sandbox import (
                            enter_plugin_context, exit_plugin_context, guarded_exec, runtime_guard,
                            trusted_internal_imports,
                        )
                        token = enter_plugin_context(plugin_id, permissions, os.path.dirname(backend_dir), sandbox_disabled)
                        byte_code = spec.loader.get_code(module_name)
                        if byte_code is None:
                            raise ValueError(f"插件模块无法编译: {module_name}")
                        with runtime_guard(), trusted_internal_imports():
                            guarded_exec(byte_code, module.__dict__)
                except ImportError as e:
                    Log.error(f"[PluginLoader] 加载插件模块 {module_name} 失败: 导入被阻止 - {e}")
                    for loaded_module_name in tuple(sys.modules):
                        if loaded_module_name == module_name or loaded_module_name.startswith(module_prefix):
                            del sys.modules[loaded_module_name]
                    clear_declared_hooks_for_module(module_name)
                    raise PluginModuleLoadError(
                        plugin_id,
                        module_name,
                        f"导入被阻止: {e}",
                        type(e).__name__,
                    ) from e
                except Exception as e:
                    Log.error(f"[PluginLoader] 加载插件模块 {module_name} 失败: {e}")
                    for loaded_module_name in tuple(sys.modules):
                        if loaded_module_name == module_name or loaded_module_name.startswith(module_prefix):
                            del sys.modules[loaded_module_name]
                    clear_declared_hooks_for_module(module_name)
                    raise PluginModuleLoadError(
                        plugin_id,
                        module_name,
                        str(e),
                        type(e).__name__,
                    ) from e
                finally:
                    spec._initializing = False
                    if sys.modules.get(module_name) is not module and namespace.__dict__.get('backend') is module:
                        del namespace.backend
                    if not sandbox_disabled:
                        exit_plugin_context(token)

                sdk_plugin_class = self._find_sdk_plugin_class(
                    plugin_id,
                    module,
                    manifest,
                    plugin_dir=os.path.dirname(backend_dir),
                )
                if sdk_plugin_class is not None:
                    hook_defs = HookRegistry.collect(module)
                    if not hook_defs.is_empty():
                        sdk_plugin_class._hook_definitions = hook_defs
                    return sdk_plugin_class

        return None

    def _find_sdk_plugin_class(
        self,
        plugin_id: str,
        module,
        manifest: Dict,
        plugin_dir: str = '',
    ) -> Optional[type]:
        """模块带 plugin 属性时构建 SDK 插件类，否则返回 None。"""
        try:
            module.plugin
        except AttributeError:
            return None
        return build_sdk_plugin_class(plugin_id, module, manifest, plugin_dir=plugin_dir)

    def _register_from_manifest(self, plugin: BasePlugin, manifest: Dict, register_callables: bool = True):
        """按清单注册事件、节点动作、前端组件、API/WS 路由、调度任务与集群动作。"""
        registry = plugin.context.registry

        ensure_manifest_definitions_registered(plugin.plugin_id, manifest)
        registry.register_plugin_dependencies(
            plugin.plugin_id,
            normalize_plugin_dependencies(plugin.plugin_id, manifest.get('dependencies', [])),
        )

        for event_sub in manifest.get('events', []):
            if isinstance(event_sub, dict):
                event_name = event_sub.get('name', '')
                handler_name = event_sub.get('handler', '')
            else:
                event_name = event_sub
                handler_name = ''

            if event_name:
                handler = None
                if handler_name:
                    handler = self._resolve_event_handler(plugin, handler_name, event_name)
                BasePlugin.subscribe_event(plugin, event_name, handler)

        for action_def in manifest.get('node_actions', []):
            if isinstance(action_def, dict):
                action_name = action_def.get('name', '')
                handler_name = action_def.get('handler', '')
                needs_sig = action_def.get('needs_signature', False)
                direction = str(action_def.get('direction') or 'node_to_panel')
            else:
                action_name = action_def
                handler_name = ''
                needs_sig = False
                direction = 'node_to_panel'

            if action_name:
                handler = self._resolve_handler(plugin, handler_name) if handler_name else None
                BasePlugin.register_node_action(
                    plugin,
                    action_name,
                    handler,
                    needs_sig,
                    direction,
                    action_def.get('timeout_seconds', 30) if isinstance(action_def, dict) else 30,
                    action_def.get('protocol_version', 1) if isinstance(action_def, dict) else 1,
                    **({'guarded_input':action_def['guarded_input']} if isinstance(action_def,dict) and action_def.get('guarded_input') is not None else {}),
                )

        for comp_def in manifest.get('frontend', []):
            BasePlugin.register_frontend_component(
                plugin,
                comp_def.get('name', ''),
                comp_def.get('type', 'widget'),
                comp_def.get('entry', ''),
                route_path=comp_def.get('route', ''),
                menu_title=comp_def.get('menu_title', ''),
                menu_icon=comp_def.get('menu_icon', ''),
                menu_order=comp_def.get('menu_order', 0),
                title=comp_def.get('title', ''),
                icon=comp_def.get('icon', ''),
                required_permission=comp_def.get('required_permission', ''),
                dashboard=comp_def.get('dashboard') or {},
                props=comp_def.get('props', {}),
                frontend_dependencies=comp_def.get('frontend_dependencies') or comp_def.get('dependencies') or [],
                styles=comp_def.get('styles') or [],
                scripts=comp_def.get('scripts') or [],
                menu_section=comp_def.get('menu_section', ''),
                menu_parent=comp_def.get('menu_parent', ''),
                menu_title_key=comp_def.get('menu_title_key', ''),
                menu_parent_title=comp_def.get('menu_parent_title', ''),
                menu_parent_title_key=comp_def.get('menu_parent_title_key', ''),
                menu_parent_icon=comp_def.get('menu_parent_icon', ''),
                menu_parent_order=comp_def.get('menu_parent_order'),
                menu_active_route=comp_def.get('menu_active_route', ''),
            )

        config_entry = manifest.get('config_entry')
        if config_entry:
            normalized = normalize_config_entry_definition(
                plugin.plugin_id,
                config_entry,
                plugin.plugin_name,
            )
            BasePlugin.register_config_entry(
                plugin,
                normalized['component_name'],
                normalized['entry_file'],
                title=normalized['title'],
                icon=normalized['icon'],
                props=normalized['props'],
                required_permission=normalized['required_permission'],
                frontend_dependencies=normalized.get('frontend_dependencies') or [],
                title_key=normalized.get('title_key') or '',
            )

        host_slots = manifest.get('host_slots', [])
        if host_slots:
            SlotRegistry().unregister_plugin(plugin.plugin_id)
            SlotRegistry().register_contributions(plugin.plugin_id, host_slots)

        for route_def in manifest.get('api_routes', []):
            path = route_def.get('path', '')
            handler_name = route_def.get('handler', '')
            methods = route_def.get('methods', ['GET', 'POST'])
            required_permission = route_def.get('required_permission', 'plugin.manage')
            authentication = route_def.get('authentication', 'user')
            max_body_bytes = route_def.get('max_body_bytes')
            verifier_name = route_def.get('webhook_verifier')
            resource_scope = str(route_def.get('resource_scope') or '').strip()
            resource_param = str(route_def.get('resource_param') or '').strip()
            if path and handler_name:
                handler = self._resolve_handler(plugin, handler_name)
                webhook_verifier = (
                    self._resolve_handler(plugin, verifier_name)
                    if authentication == 'signed_webhook'
                    else None
                )
                if handler:
                    BasePlugin.register_api_route(
                        plugin,
                        path,
                        handler,
                        methods,
                        required_permission,
                        authentication=authentication,
                        max_body_bytes=max_body_bytes,
                        webhook_verifier=webhook_verifier,
                        resource_scope=resource_scope,
                        resource_param=resource_param,
                        admission_class=str(route_def.get('admission_class') or 'standard').strip().lower(),
                        **({'download_stream':True} if route_def.get('download_stream') is True else {}),
                    )

        for route_def in manifest.get('websocket_routes', []):
            path = route_def.get('path', '')
            consumer_name = route_def.get('consumer', '')
            required_permission = route_def.get('required_permission', '')
            resource_scope = str(route_def.get('resource_scope') or '').strip()
            resource_param = str(route_def.get('resource_param') or '').strip()
            if path and consumer_name:
                consumer_class = self._resolve_consumer_class(plugin, consumer_name)
                if consumer_class:
                    BasePlugin.register_ws_route(
                        plugin,
                        path,
                        consumer_class,
                        required_permission,
                        resource_scope=resource_scope,
                        resource_param=resource_param,
                    )

        if register_callables:
            self._register_manifest_callables(plugin, manifest)

        # 注册插件定时任务：遍历 manifest['scheduler_jobs'] 调用
        # host_register_scheduler_job，将 SchedulerJobSpec 注册到
        # SchedulerPortAdapter，由其内部的 BackgroundScheduler 驱动。
        scheduler_jobs = manifest.get('scheduler_jobs') or []
        if scheduler_jobs:
            from src.apps.plugin.core.port_adapters import SchedulerPortAdapter
            from src.apps.plugin.ports.scheduler import (
                CronSchedule,
                IntervalSchedule,
                SchedulerJobSpec,
            )

            # 调度任务由宿主加载器注册，与 _unregister_manifest_scheduler_jobs
            # 对称：不依赖具体插件适配器是否暴露 host_register_scheduler_job
            # （声明式 SdkPluginAdapter 就没有该方法，旧实现在此 AttributeError）。
            scheduler_port = SchedulerPortAdapter.default()
            plugin_id = plugin.plugin_id
            for job_def in scheduler_jobs:
                job_id = str(job_def.get('id') or '').strip()
                if not job_id:
                    continue
                schedule_def = job_def.get('schedule') or {}
                if schedule_def.get('interval_seconds') is not None:
                    schedule = IntervalSchedule(int(schedule_def['interval_seconds']))
                elif schedule_def.get('cron') is not None:
                    cron = schedule_def['cron']
                    schedule = CronSchedule(
                        hour=str(cron.get('hour') or '*'),
                        minute=str(cron.get('minute') or '0'),
                        day_of_week=str(cron.get('day_of_week') or '*'),
                    )
                else:
                    Log.error(
                        f"[PluginLoader] 插件 {plugin_id} 的 scheduler_job {job_id!r} 缺少受支持的 schedule"
                    )
                    continue
                try:
                    scheduler_port.register_job(
                        SchedulerJobSpec(
                            plugin_id=plugin_id,
                            job_id=job_id,
                            schedule=schedule,
                            task_type=str(job_def.get('task_type') or ''),
                            payload=dict(job_def.get('payload') or {}),
                            single_instance=bool(job_def.get('single_instance', True)),
                        ),
                        replace=True,
                    )
                except Exception as exc:
                    Log.error(
                        f"[PluginLoader] 插件 {plugin_id} 注册 scheduler_job "
                        f"{job_id!r} 失败: {exc}"
                    )

        cluster_actions = manifest.get("cluster_actions", [])
        if cluster_actions:
            for action_spec in cluster_actions:
                provider_class_path = action_spec.get("provider_class", "")
                try:
                    raise ValueError(
                        "cluster_actions.provider_class 字符串分派已移除；"
                        "请通过模块注册表声明 provider callable"
                    )
                except Exception as e:
                    Log.error(f"[PluginLoader] 注册集群动作提供者失败: {provider_class_path}: {e}")

    def _register_agent_tool_modules(self, plugin: BasePlugin, manifest: Dict) -> None:
        """校验并注册清单声明的单个 Agent 工具模块。"""
        declarations = manifest.get("agent_tools")
        if declarations is None:
            return
        from src.plugin_sdk.system.agent_tools import AgentToolModuleDeclaration

        if not isinstance(declarations, list) or len(declarations) != 1:
            raise ValueError("agent_tools 必须声明一个工具模块")
        declaration = declarations[0]
        if not isinstance(declaration, dict) or set(declaration) != {"module_id", "hook_name", "provider"}:
            raise ValueError("agent_tools 声明必须包含 module_id、hook_name 和 provider")
        if declaration["module_id"] != plugin.plugin_id:
            raise ValueError("agent_tools.module_id 必须与插件 ID 一致")
        hooks = {hook["name"] for hook in manifest.get("plugin_hooks", [])}
        if not isinstance(declaration["hook_name"], str) or declaration["hook_name"] not in hooks:
            raise ValueError("agent_tools.hook_name 必须是已声明的 Hook")
        if not isinstance(declaration["provider"], str) or not declaration["provider"].isidentifier():
            raise ValueError("agent_tools.provider 必须是已注册的处理函数名")
        provider = self._resolve_handler(plugin, declaration["provider"])
        if provider is None or not isinstance(plugin, (SdkPluginAdapter, PluginServiceAdapter)):
            raise ValueError("agent_tools.provider 未注册")
        context = plugin.context
        module = PluginSandbox().execute_safe(
            plugin.plugin_id,
            provider,
            permissions=context.permissions,
            plugin_dir=context.plugin_dir,
            sandbox_disabled=context.sandbox_disabled,
        )
        if (
            not isinstance(module, AgentToolModuleDeclaration)
            or module.module_id != declaration["module_id"]
            or module.hook_name != declaration["hook_name"]
        ):
            raise ValueError("Agent 工具模块与清单声明不一致")
        plugin._bound_sdk_context().agent_tools.register(module)

    def _register_manifest_callables(self, plugin: BasePlugin, manifest: Dict):
        """注册清单声明的 plugin_apis 与 plugin_hooks 处理函数。"""
        for api_def in manifest.get('plugin_apis', []):
            api_name = normalize_plugin_callable_name(api_def.get('name'), 'name')
            handler = self._resolve_handler(plugin, api_def.get('handler', ''))
            if handler:
                BasePlugin.register_plugin_api(
                    plugin,
                    api_name,
                    handler,
                    description=api_def.get('description', ''),
                )

        for hook_def in manifest.get('plugin_hooks', []):
            hook_name = normalize_plugin_callable_name(hook_def.get('name'), 'name')
            handler = self._resolve_handler(plugin, hook_def.get('handler', ''))
            if handler:
                BasePlugin.register_plugin_hook(
                    plugin,
                    hook_name,
                    handler,
                    description=hook_def.get('description', ''),
                )

    def _resolve_handler(self, plugin: BasePlugin, handler_name):
        """解析 handler：callable 直接绑定，字符串走插件显式注册表。"""
        if callable(handler_name) and not isinstance(handler_name, str):
            if isinstance(plugin, (SdkPluginAdapter, PluginServiceAdapter)):
                return plugin.bind_external_handler(handler_name)
            return self._bind_plugin_handler(plugin, handler_name)
        if not handler_name:
            return None
        if not isinstance(plugin, (SdkPluginAdapter, PluginServiceAdapter)):
            Log.error(f"[PluginLoader] 插件 {plugin.plugin_id} 未提供显式 handler 注册表: {handler_name}")
            return None
        try:
            return plugin.resolve_handler(str(handler_name))
        except Exception as exc:
            Log.error(f"[PluginLoader] 插件 {plugin.plugin_id} 处理函数解析失败: {handler_name}: {exc}")
            return None

    def _resolve_event_handler(self, plugin: BasePlugin, handler_name, event_name: str):
        """解析 manifest 事件处理器，并在 SDK 边界规范化宿主事件 DTO。"""
        if callable(handler_name) and not isinstance(handler_name, str):
            if isinstance(plugin, (SdkPluginAdapter, PluginServiceAdapter)):
                return plugin.bind_event_handler(handler_name, default_name=event_name)
            return self._bind_plugin_handler(plugin, handler_name)
        return self._resolve_handler(plugin, handler_name)

    def _resolve_module_handler(self, plugin: BasePlugin, handler_name: str):
        """字符串模块路径分派已移除；handler 必须来自显式注册表。"""
        return None

    def _resolve_consumer_class(self, plugin: BasePlugin, consumer_name):
        """解析 manifest 中的 backend.module.Consumer WebSocket consumer。"""
        if callable(consumer_name) and not isinstance(consumer_name, str):
            return consumer_name
        Log.error(f"[PluginLoader] 插件 {plugin.plugin_id} WebSocket Consumer 必须作为 callable 显式注册: {consumer_name}")
        return None

    def _bind_plugin_handler(self, plugin: BasePlugin, handler):
        """包装插件 handler：调用期间绑定插件身份与正确的 SDK 上下文。"""
        def target_context():
            """推导 handler 执行时应绑定的上下文（同插件当前上下文优先）。"""
            try:
                current_context = get_context()
            except RuntimeError:
                current_context = None
            try:
                current_plugin_id = current_context.plugin_id if current_context is not None else ''
            except AttributeError:
                current_plugin_id = ''
            if (
                current_context is not None
                and str(current_plugin_id or '') == str(plugin.plugin_id)
            ):
                return current_context
            try:
                resolver = plugin._bound_sdk_context
            except AttributeError:
                resolver = None
            if callable(resolver):
                return resolver()
            try:
                sdk_context = plugin._sdk_context
            except AttributeError:
                sdk_context = None
            if sdk_context is not None:
                return sdk_context
            return plugin.context

        if inspect.iscoroutinefunction(handler):
            @wraps(handler)
            async def async_handler(*args, **kwargs):
                """异步 handler 包装：在插件上下文绑定内等待原协程。"""
                with bind_plugin(plugin):
                    with bind_context(target_context()):
                        return await handler(*args, **kwargs)

            return async_handler

        @wraps(handler)
        def sync_handler(*args, **kwargs):
            """同步 handler 包装：在插件上下文绑定内执行原函数。"""
            with bind_plugin(plugin):
                with bind_context(target_context()):
                    return handler(*args, **kwargs)

        return sync_handler

    def _setup_plugin_venv(self, plugin_id: str, plugin_dir: str):
        """创建（如缺失）并安装插件隔离 venv 依赖，成功后加入模块搜索路径。"""
        with plugin_venv_manager.dependency_lock(plugin_dir):
            has_venv = plugin_venv_manager.has_venv(plugin_dir)
            if not has_venv:
                ok, msg = plugin_venv_manager.create_venv(plugin_dir)
                if not ok:
                    Log.error(f"[PluginLoader] 插件 {plugin_id} 创建隔离环境失败: {msg}")
                    raise RuntimeError(
                        f"插件 {plugin_id} 创建隔离环境失败: {msg}"
                    )

            ok, msg = plugin_venv_manager.install_requirements(plugin_dir)
        if ok:
            plugin_venv_manager.add_to_path(plugin_id, plugin_dir)
            Log.info(f"[PluginLoader] 插件 {plugin_id} 隔离依赖已安装")
        else:
            raise RuntimeError(f"插件 {plugin_id} 隔离依赖安装失败: {msg}")

    @_serialize_plugin_modules
    def unload_plugin(self, plugin_id: str, sandbox_disabled: bool = False):
        """卸载插件：执行 on_unload、注销全部宿主托管资源并清理模块缓存。"""
        info = self._loaded_plugins.get(plugin_id)
        if not info:
            return

        info['ready'] = False
        plugin = info['instance']

        if not sandbox_disabled:
            sandbox = PluginSandbox()
            event_bus = EventBus()
            registry = PluginRegistry()

            try:
                sandbox.execute_safe(
                    plugin_id,
                    plugin.on_unload,
                    permissions=plugin.context.permissions,
                    plugin_dir=info.get('dir', ''),
                    sandbox_disabled=sandbox_disabled,
                )
            except PluginExecutionError as e:
                Log.warning(f"[PluginLoader] 插件 {plugin_id} 卸载时出错: {e}")
        else:
            try:
                plugin.on_unload()
            except Exception as e:
                Log.warning(f"[PluginLoader] 插件 {plugin_id} 卸载时出错: {e}")

        self._unregister_manifest_scheduler_jobs(
            plugin_id,
            info.get('manifest') or {},
        )
        # 撤掉本插件向 Agent 贡献的工具模块与已注册工具。不经 manifest 读取：
# 模块记录在数据库里由注册身份决定，直接按插件身份清理更准确。
        try:
            from src.apps.agent.repositories.catalog import unregister_operation_modules_by_owner
            from src.apps.agent.tools.plugin_tools import unregister_plugin_agent_tools

            unregister_operation_modules_by_owner(plugin_id)
            unregister_plugin_agent_tools(plugin_id)
        except Exception as exc:
            Log.debug(f"[PluginLoader] 插件 {plugin_id} 清理 Agent 工具模块失败: {exc}")
        self._unregister_owned_runtime_resources(plugin_id)
        self._stop_plugin_local_services(plugin_id)
        self._stop_plugin_node_tcp_relays(plugin_id)
        unregister_plugin_guard(plugin_id)
        unregister_plugin_docs(plugin_id)

        event_bus = EventBus()
        event_bus.unsubscribe_all(plugin_id)
        # 从共享注册表（API 层读取侧）注销：临时 PluginRegistry 实例只能清理
        # sys.modules 模块缓存，共享表里的陈旧路由与 handler 引用会残留——
        # 卸载后下一次请求命中陈旧路由，其延迟相对导入在已被清空的模块
        # 缓存上解析失败（ModuleNotFoundError），且陈旧路由还会短路冷运行时
        # 的按需重载。
        from src.apps.plugin.core.manager import plugin_manager
        plugin_manager.registry.unregister_plugin(plugin_id)
        clear_declared_hooks_for_module(f'plugins.{plugin_id}.backend')
        plugin_venv_manager.remove_from_path(plugin_id, info.get('dir', ''))
        self._loaded_plugins.pop(plugin_id, None)

        Log.success(f"[PluginLoader] 插件 {plugin_id} 已卸载")
        # 与加载成功对称：卸载完全成功后发布；载荷只含插件身份，非阻断。
        _publish_plugin_lifecycle_event(
            'system.plugin_unloaded', plugin_id,
            str((info.get('manifest') or {}).get('version') or ''),
        )

    @staticmethod
    def _unregister_owned_runtime_resources(plugin_id: str) -> None:
        """宿主侧最终清理：注销 Worker handler、调度任务与 SCM 提供方。"""
        from src.apps.plugin.core.port_adapters import SchedulerPortAdapter
        from src.apps.plugin.ports.scm import default_scm_provider_registry
        from src.apps.workers.task_queue import unregister_handlers_by_owner

        unregister_handlers_by_owner(plugin_id)
        SchedulerPortAdapter.default().unregister_plugin_jobs(plugin_id)
        default_scm_provider_registry.unregister(plugin_id)

    @staticmethod
    def _unregister_manifest_scheduler_jobs(plugin_id: str, manifest: Dict) -> None:
        """注销插件 manifest 声明的全部调度任务。

        调度任务由宿主加载器注册，因此其生命周期清理同样由宿主负责，
        不依赖插件自行实现 ``on_unload``，也不要求插件额外获得管理权限。
        """
        scheduler_jobs = manifest.get('scheduler_jobs') or []
        if not scheduler_jobs:
            return

        from src.apps.plugin.core.port_adapters import SchedulerPortAdapter

        scheduler_port = SchedulerPortAdapter.default()
        for job_def in scheduler_jobs:
            job_id = str(job_def.get('id') or '').strip()
            if not job_id:
                continue
            try:
                scheduler_port.unregister_job(plugin_id, job_id)
            except Exception as exc:
                Log.warning(
                    f"[PluginLoader] 插件 {plugin_id} 注销 scheduler_job {job_id!r} 失败: {exc}"
                )

    @staticmethod
    def _stop_plugin_local_services(plugin_id: str) -> None:
        """停止插件通过通用本地服务端口启动的全部进程。"""
        from src.apps.plugin.core.port_adapters import LocalServicePortAdapter

        try:
            LocalServicePortAdapter.default().stop_all(plugin_id)
        except Exception as exc:
            Log.warning(f"[PluginLoader] 插件 {plugin_id} 清理本地服务失败: {exc}")

    @staticmethod
    def _stop_plugin_node_tcp_relays(plugin_id: str) -> None:
        """停止插件通过通用节点服务端口启动的全部 TCP relay。"""
        from src.apps.plugin.core.port_adapters import NodeServicePortAdapter

        try:
            NodeServicePortAdapter.default().stop_all_tcp_relays(plugin_id)
        except Exception as exc:
            Log.warning(f"[PluginLoader] 插件 {plugin_id} 清理节点 TCP relay 失败: {exc}")

    @_serialize_plugin_modules
    def reload_plugin(self, plugin_id: str) -> BasePlugin:
        """重载插件：先卸载再按原目录重新加载。"""
        info = self._loaded_plugins.get(plugin_id)
        if not info:
            raise ValueError(f"插件 {plugin_id} 未加载")

        plugin_dir = info['dir']
        self.unload_plugin(plugin_id)
        return self.load_plugin(plugin_dir)

    def get_loaded_plugin(self, plugin_id: str) -> Optional[Dict]:
        """返回指定插件的加载状态记录，未加载时返回 None。"""
        return self._loaded_plugins.get(plugin_id)

    def get_all_loaded_plugins(self) -> Dict[str, Dict]:
        """返回全部已加载插件记录的浅拷贝。"""
        return dict(self._loaded_plugins)
