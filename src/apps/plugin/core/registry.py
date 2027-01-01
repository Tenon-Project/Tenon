"""插件注册中心：集中管理插件实例及其 API、Hook、节点 action、HTTP 路由、
前端组件与仪表盘模块的注册、查询、授权校验与受控调用。
"""
from src.plugin_sdk.optional_member import read_optional_member
import os
import sys
import asyncio
import copy
import importlib
import inspect
import re
import threading
import time
import hashlib
from contextvars import copy_context
from types import FunctionType, MethodType
from contextlib import nullcontext
from typing import Any, Callable, Dict, List, Optional

from channels.db import database_sync_to_async

from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request
from src.apps.plugin.base import BasePlugin, PluginContext
from src.apps.plugin.core.sandbox import PluginSandbox, trusted_internal_imports
from src.apps.plugin.core.invocation import (
    create_invocation_context,
    InvocationContextManager,
    get_current_invocation,
    get_current_approved_execution,
)
from src.plugin_sdk.system.approval_execution import canonical_hook_payload
from src.plugin_sdk.runtime import bind_context as bind_sdk_context
from src.apps.plugin.permissions import build_scoped_plugin_permission


def normalize_frontend_entry_file(entry_file: str, allowed_extensions=None) -> str:
    """规范化并校验插件前端入口文件路径。

    Args:
        entry_file: 原始入口文件声明。
        allowed_extensions: 允许的扩展名集合，缺省为 .vue/.js/.ts。

    Returns:
        去除冗余分隔符后的相对路径。

    Raises:
        ValueError: 入口为空、为绝对路径、包含路径穿越或扩展名不在白名单内。
    """
    allowed_extensions = tuple(allowed_extensions or ('.vue', '.js', '.ts'))
    entry_file = str(entry_file or '').strip().replace('\\', '/')
    if not entry_file:
        raise ValueError("前端入口文件不能为空")
    if os.path.isabs(entry_file):
        raise ValueError("前端入口文件不能使用绝对路径")
    parts = [part for part in entry_file.split('/') if part]
    if not parts or any(part == '..' for part in parts):
        raise ValueError("前端入口文件不能包含路径穿越")
    if not entry_file.endswith(allowed_extensions):
        raise ValueError(f"前端入口文件必须是: {', '.join(allowed_extensions)}")
    return '/'.join(parts)


def normalize_frontend_asset_files(value, allowed_extensions):
    """将前端资源文件声明规范化为经入口校验的相对路径列表。

    Args:
        value: 字符串或字符串列表声明。
        allowed_extensions: 允许的扩展名集合。

    Returns:
        过滤空项后的资源路径列表。

    Raises:
        ValueError: 声明不是字符串列表，或某项未通过入口文件校验。
    """
    if value in (None, ''):
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise ValueError("前端资源声明必须是字符串列表")
    return [
        normalize_frontend_entry_file(item, allowed_extensions)
        for item in value
        if str(item or '').strip()
    ]


def normalize_frontend_dependencies(value):
    """将前端依赖声明规范化为合法的宿主模块名列表。

    Args:
        value: 字符串或字符串列表声明。

    Returns:
        去除空白项后的依赖名列表。

    Raises:
        ValueError: 声明不是字符串列表，或依赖名不满足可调用命名规则。
    """
    if value in (None, ''):
        return []
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise ValueError("前端依赖声明必须是字符串列表")
    dependencies = []
    for item in value:
        dependency = str(item or '').strip()
        if not dependency:
            continue
        if not PLUGIN_CALLABLE_NAME_PATTERN.match(dependency):
            raise ValueError(f"无效的前端依赖名: {dependency}")
        dependencies.append(dependency)
    return dependencies


PLUGIN_CALLABLE_NAME_PATTERN = re.compile(r'^[A-Za-z0-9_.-]+$')
DASHBOARD_SIZES = ('small', 'medium', 'large', 'wide')
DASHBOARD_DEFAULT_SIZE = 'medium'


def _approved_hook_delegation_id(
    caller_plugin_id: str,
    target_plugin_id: str,
    hook_name: str,
    args: tuple[object, ...],
    kwargs: dict[str, object],
    parent_context,
) -> str:
    """校验审批委托的调用绑定并返回对应审批 ID。

    无当前审批执行绑定时返回空串；绑定与调用方、目标、Hook、最终用户、
    operation 或 payload 摘要任一不匹配时拒绝委托。

    Raises:
        PermissionError: 缺少父调用上下文，或绑定校验任一项不通过。
    """
    binding = get_current_approved_execution()
    if binding is None:
        return ""
    if parent_context is None:
        raise PermissionError("审批委托缺少父调用上下文")
    if (
        binding.caller_plugin_id != caller_plugin_id
        or parent_context.target_plugin_id != caller_plugin_id
        or parent_context.actor_user_id != binding.final_user_id
        or binding.target_plugin_id != target_plugin_id
        or binding.hook_name != hook_name
    ):
        raise PermissionError("审批委托调用绑定不匹配")
    if kwargs or len(args) != 1 or not isinstance(args[0], dict):
        raise PermissionError("审批委托 Hook payload 形态不匹配")
    payload = args[0]
    if payload.get("operation_id") != binding.operation_id:
        raise PermissionError("审批委托 operation 不匹配")
    # 摘要只覆盖业务载荷 {operation_id, args}：`actor_context` 是调用方附加
    # 的身份摘要，不参与委托授权。这与业务侧（如 node_install 的
    # `_delegation_hook_payload`）的重算口径一致——把附加信息算进去会让
    # 两侧摘要永远对不上。
    digest_payload = {
        "operation_id": payload.get("operation_id"),
        "args": payload.get("args"),
    }
    digest = hashlib.sha256(canonical_hook_payload(digest_payload).encode("utf-8")).hexdigest()
    if digest != binding.hook_payload_digest:
        raise PermissionError("审批委托 payload 摘要不匹配")
    return binding.approval_id
PLUGIN_API_ROUTE_RESERVED_PREFIXES = frozenset({
    'api',
    'config',
    'delete',
    'disable',
    'distribution',
    'enable',
    'frontend',
    'git',
    'group',
    'groups',
    'logs',
    'node',
    'packages',
    'permissions',
    'reload',
    'static',
    'uninstall-progress',
    'unload',
})


def normalize_plugin_callable_name(name: str, field_name: str = 'name') -> str:
    """规范化并校验插件调用定义名称（API/Hook 名等）。

    Raises:
        ValueError: 名称为空或不满足命名规则。
    """
    name = str(name or '').strip()
    if not name:
        raise ValueError(f"插件调用定义 {field_name} 不能为空")
    if not PLUGIN_CALLABLE_NAME_PATTERN.match(name):
        raise ValueError(f"无效的插件调用定义 {field_name}: {name}")
    return name


def describe_plugin_callable(handler: Callable[..., object]) -> str:
    """返回可用于审计的稳定 callable 名称。"""
    if isinstance(handler, (FunctionType, MethodType)) and handler.__name__:
        return handler.__name__
    return type(handler).__name__ or 'route_handler'


def normalize_plugin_api_route_path(path: str) -> str:
    """规范化插件 API 路由路径，拒绝路径穿越与保留前缀冲突。

    Raises:
        ValueError: 路径为空、包含 ``..`` 穿越段，或首段与保留路由前缀冲突。
    """
    path = str(path or '').strip().replace('\\', '/').strip('/')
    if not path:
        raise ValueError("插件 API 路径不能为空")
    parts = [part for part in path.split('/') if part]
    if not parts:
        raise ValueError("插件 API 路径不能为空")
    if any(part == '..' for part in parts):
        raise ValueError("插件 API 路径不能包含路径穿越")
    if parts[0] in PLUGIN_API_ROUTE_RESERVED_PREFIXES:
        raise ValueError(f"插件 API 路径与保留路由冲突: {parts[0]}")
    return '/'.join(parts)


_ASYNC_BRIDGE_EXECUTOR_LOCK = threading.Lock()
_ASYNC_BRIDGE_EXECUTOR = None


def _get_async_bridge_executor():
    """懒创建并返回同步桥接专用的全局线程池（双重检查加锁）。"""
    global _ASYNC_BRIDGE_EXECUTOR
    if _ASYNC_BRIDGE_EXECUTOR is None:
        with _ASYNC_BRIDGE_EXECUTOR_LOCK:
            if _ASYNC_BRIDGE_EXECUTOR is None:
                from concurrent.futures import ThreadPoolExecutor

                _ASYNC_BRIDGE_EXECUTOR = ThreadPoolExecutor(
                    max_workers=16,
                    thread_name_prefix="PluginAsyncBridge",
                )
    return _ASYNC_BRIDGE_EXECUTOR


def _run_awaitable_sync(awaitable):
    """同步执行 awaitable：无运行中事件循环时直接 ``asyncio.run``，
    否则提交到桥接线程池在新事件循环中执行，并携带调用方上下文。
    """
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(awaitable)

    def runner():
        """在桥接线程内新建事件循环并运行 awaitable 至完成。"""
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            return loop.run_until_complete(awaitable)
        finally:
            loop.close()

    caller_context = copy_context()
    future = _get_async_bridge_executor().submit(caller_context.run, runner)
    return future.result()


def _run_coroutine_function_sync(func: Callable, *args, **kwargs):
    """以同步方式调用协程函数并返回其结果。"""
    async def invoke():
        """将协程函数调用包装为 awaitable。"""
        return await func(*args, **kwargs)

    return _run_awaitable_sync(invoke())


def normalize_config_entry_definition(plugin_id: str, definition: Dict[str, Any],
                                      plugin_name: str = '') -> Dict[str, Any]:
    """规范化插件配置入口定义为完整的声明字典。

    Raises:
        ValueError: 定义不是字典、props 不是对象或权限声明非法。
    """
    if not isinstance(definition, dict):
        raise ValueError(f"无效的插件配置入口定义: {definition}")
    entry_file = normalize_frontend_entry_file(
        definition.get('entry') or definition.get('entry_file') or ''
    )
    component_name = (
        definition.get('name')
        or definition.get('component_name')
        or 'PluginConfig'
    )
    title = (
        definition.get('title')
        or definition.get('menu_title')
        or f"{plugin_name or plugin_id}配置"
    )
    props = definition.get('props') or {}
    if not isinstance(props, dict):
        raise ValueError("插件配置入口 props 必须是对象")
    required_permission = definition.get('required_permission') or 'setting.manage'
    if not isinstance(required_permission, (str, list)) or not required_permission:
        raise ValueError("插件配置入口 required_permission 必须是权限名或权限列表")
    return {
        'plugin_id': plugin_id,
        'component_name': str(component_name).strip() or 'PluginConfig',
        'component_type': 'config',
        'entry_file': entry_file,
        'title': str(title).strip() or f"{plugin_name or plugin_id}配置",
        # 标题 i18n 键（如 plugin.<id>.config.title），前端命中语言包时优先渲染
        'title_key': str(definition.get('title_key') or '').strip(),
        'icon': str(definition.get('icon') or definition.get('menu_icon') or 'setting').strip(),
        'props': props,
        'required_permission': required_permission,
        # 配置组件运行时编译可用的宿主模块白名单（如 vue-i18n），与页面组件同一契约
        'frontend_dependencies': normalize_frontend_dependencies(definition.get('frontend_dependencies')),
    }


def _normalize_dashboard_size(size: Any, field_name: str = 'size') -> str:
    """规范化单个仪表盘模块尺寸；空值返回默认尺寸。

    Raises:
        ValueError: 尺寸不在允许的规格集合内。
    """
    size = str(size or '').strip().lower()
    if not size:
        return DASHBOARD_DEFAULT_SIZE
    if size not in DASHBOARD_SIZES:
        raise ValueError(f"仪表盘模块 {field_name} 只能是: {', '.join(DASHBOARD_SIZES)}")
    return size


def _normalize_dashboard_sizes(value: Any) -> List[str]:
    """规范化仪表盘模块允许尺寸列表，去重保序；空值回退全部规格。

    Raises:
        ValueError: 声明不是列表，或某项尺寸非法。
    """
    if value in (None, ''):
        return list(DASHBOARD_SIZES)
    if isinstance(value, str):
        value = [value]
    if not isinstance(value, list):
        raise ValueError("仪表盘模块 allowed_sizes 必须是列表")
    sizes = []
    for item in value:
        size = _normalize_dashboard_size(item, 'allowed_sizes')
        if size not in sizes:
            sizes.append(size)
    return sizes or list(DASHBOARD_SIZES)


def normalize_dashboard_definition(definition: Dict[str, Any]) -> Dict[str, Any]:
    """规范化仪表盘模块定义，并将默认/最小尺寸纠正到允许规格内。"""
    if not isinstance(definition, dict):
        definition = {}
    allowed_sizes = _normalize_dashboard_sizes(
        definition.get('allowed_sizes') or definition.get('sizes')
    )
    default_size = _normalize_dashboard_size(definition.get('default_size'), 'default_size')
    if default_size not in allowed_sizes:
        default_size = allowed_sizes[0]
    min_size = _normalize_dashboard_size(definition.get('min_size') or allowed_sizes[0], 'min_size')
    if min_size not in allowed_sizes:
        min_size = allowed_sizes[0]
    return {
        'title': str(definition.get('title') or '').strip(),
        'icon': str(definition.get('icon') or '').strip(),
        'default_size': default_size,
        'min_size': min_size,
        'allowed_sizes': allowed_sizes,
        'order': int(definition.get('order') or 0),
        'default_hidden': bool(definition.get('default_hidden', False)),
    }


def normalize_dashboard_layout_constraints(definition: Dict[str, Any]) -> Dict[str, int]:
    """规范化仪表盘模块的布局尺寸约束（复用仪表盘校验逻辑）。"""
    from src.apps.dashboard.modules.validation import normalize_layout_constraints

    raw = definition if isinstance(definition, dict) else {}
    return normalize_layout_constraints({
        'minW': raw.get('minW') or raw.get('min_w'),
        'minH': raw.get('minH') or raw.get('min_h'),
        'maxW': raw.get('maxW') or raw.get('max_w'),
        'maxH': raw.get('maxH') or raw.get('max_h'),
        'defaultW': raw.get('defaultW') or raw.get('default_w'),
        'defaultH': raw.get('defaultH') or raw.get('default_h'),
    })


def normalize_dashboard_presentation(icon: str = '', color: str = 'primary') -> Dict[str, str]:
    """规范化仪表盘模块的图标与颜色展示属性。"""
    from src.apps.dashboard.modules.validation import normalize_color, normalize_icon

    return {
        'icon': normalize_icon(icon, 'mdi-view-dashboard-outline'),
        'color': normalize_color(color, 'primary'),
    }


def normalize_dashboard_display_modes(value: Any) -> List[Dict]:
    """规范化仪表盘模块的展示模式列表，空值使用卡片/简略/详细三种默认模式。"""
    from src.apps.dashboard.modules.validation import normalize_display_modes

    return normalize_display_modes(value or [
        {'mode': 'card', 'label': '卡片', 'icon': 'mdi-card-text-outline'},
        {'mode': 'compact', 'label': '简略', 'icon': 'mdi-view-compact-outline'},
        {'mode': 'detail', 'label': '详细', 'icon': 'mdi-text-box-outline'},
    ])


class PluginRegistry:
    """插件注册中心（单例）。

    集中管理插件实例、插件 API、Hook、节点 action、HTTP 路由、前端组件、
    配置入口与仪表盘模块的注册表和受控调用入口。
    """

    _instance = None
    _instance_lock = threading.Lock()

    def __new__(cls):
        """创建或返回单例实例，首次创建时初始化全部注册表。"""
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    cls._instance = super().__new__(cls)
                    cls._instance._plugins: Dict[str, BasePlugin] = {}
                    cls._instance._plugin_contexts: Dict[str, PluginContext] = {}
                    cls._instance._node_actions: Dict[str, Dict] = {}
                    cls._instance._api_routes: Dict[str, List[Dict]] = {}
                    cls._instance._frontend_components: Dict[str, List[Dict]] = {}
                    cls._instance._config_entries: Dict[str, Dict] = {}
                    cls._instance._plugin_modules: Dict[str, Any] = {}
                    cls._instance._plugin_dependencies: Dict[str, List[Dict]] = {}
                    cls._instance._plugin_apis: Dict[str, Dict[str, Dict]] = {}
                    cls._instance._plugin_hooks: Dict[str, Dict[str, Dict]] = {}
                    cls._instance._dashboard_modules: Dict[str, Dict] = {}
                    cls._instance._enabled_plugins_cache: Optional[set] = None
                    cls._instance._enabled_plugins_cache_ts: float = 0.0
                    cls._instance._enabled_plugins_obj_cache: Optional[Dict] = None
                    cls._instance._enabled_plugins_obj_cache_ts: float = 0.0
        return cls._instance

    @classmethod
    def reset(cls):
        """清除单例实例（用于测试或插件系统重载场景）。"""
        cls._instance = None

    def register_plugin(self, plugin: BasePlugin, context: PluginContext):
        """注册插件实例及其运行时上下文。"""
        self._plugins[plugin.plugin_id] = plugin
        self._plugin_contexts[plugin.plugin_id] = context

    def unregister_plugin(self, plugin_id: str) -> None:
        """注销插件注册项，并清理其全部 Python 模块缓存。"""
        self._plugins.pop(plugin_id, None)
        self._plugin_contexts.pop(plugin_id, None)
        self._node_actions.pop(plugin_id, None)
        self._api_routes.pop(plugin_id, None)
        self._frontend_components.pop(plugin_id, None)
        self._config_entries.pop(plugin_id, None)
        self._plugin_dependencies.pop(plugin_id, None)
        self._plugin_apis.pop(plugin_id, None)
        self._plugin_hooks.pop(plugin_id, None)
        for module_type in [
            key
            for key, value in self._dashboard_modules.items()
            if value.get('plugin_id') == plugin_id
        ]:
            self._dashboard_modules.pop(module_type, None)
        module_name = self._plugin_modules.pop(plugin_id, None)
        package_prefix = f'plugins.{plugin_id}'
        module_prefixes = {package_prefix}
        if module_name:
            module_prefixes.add(str(module_name))
        stale_module_names = [
            loaded_module_name
            for loaded_module_name in tuple(sys.modules)
            if any(
                loaded_module_name == prefix
                or loaded_module_name.startswith(f'{prefix}.')
                for prefix in module_prefixes
            )
        ]
        for stale_module_name in sorted(
            stale_module_names,
            key=lambda value: value.count('.'),
            reverse=True,
        ):
            sys.modules.pop(stale_module_name, None)
        importlib.invalidate_caches()
        self.unregister_ws_route(plugin_id)

    def get_plugin(self, plugin_id: str) -> Optional[BasePlugin]:
        """按插件 ID 获取插件实例，未注册返回 None。"""
        return self._plugins.get(plugin_id)

    def get_context(self, plugin_id: str) -> Optional[PluginContext]:
        """按插件 ID 获取运行时上下文，未注册返回 None。"""
        return self._plugin_contexts.get(plugin_id)

    def get_stream_authorization(self, plugin_id: str):
        """获取插件声明的流授权对象；上下文缺失或未声明时返回 None。"""
        context = self.get_context(plugin_id)
        if context is None:
            return None
        try:
            return context._stream_authorization
        except AttributeError:
            return None

    def get_all_plugins(self) -> Dict[str, BasePlugin]:
        """返回全部已注册插件的浅拷贝。"""
        return dict(self._plugins)

    def register_plugin_dependencies(self, plugin_id: str, dependencies: List[Dict]):
        """校验并注册插件的依赖声明列表。

        Raises:
            ValueError: 依赖项不是字典或缺少 id 字段。
        """
        normalized = []
        for dep in dependencies or []:
            if not isinstance(dep, dict) or not dep.get('id'):
                raise ValueError(f"无效的插件依赖定义: {dep}")
            normalized.append({
                'id': str(dep['id']).strip(),
                'version': str(dep.get('version') or '').strip(),
                'optional': bool(dep.get('optional', False)),
            })
        self._plugin_dependencies[plugin_id] = normalized

    def get_plugin_dependencies(self, plugin_id: str) -> List[Dict]:
        """返回插件依赖声明的副本列表。"""
        return [
            dict(dep)
            for dep in self._plugin_dependencies.get(plugin_id, [])
        ]

    def plugin_depends_on(self, plugin_id: str, target_plugin_id: str) -> bool:
        """判断插件是否声明了对目标插件的依赖。"""
        return any(
            dep.get('id') == target_plugin_id
            for dep in self._plugin_dependencies.get(plugin_id, [])
        )

    def _context_has_permission(self, plugin_id: str, permission: str) -> bool:
        """判断插件上下文是否持有指定权限；上下文不存在返回 False。"""
        context = self.get_context(plugin_id)
        if not context:
            return False
        return context.has_permission(permission)

    def _is_enabled_plugin(self, plugin_id: str) -> bool:
        """查询数据库判断插件是否处于启用状态；查询失败返回 False。"""
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            return PluginModel.objects.filter(name=plugin_id, status='enabled').exists()
        except Exception as exc:
            Log.warning(f"[Registry] 检查插件 {plugin_id} 启用状态失败: {exc}")
            return False

    def _assert_cross_plugin_access(self, caller_plugin_id: str, target_plugin_id: str,
                                    permission: str, callable_name: str = ''):
        """跨插件访问断言：校验调用方权限、目标插件加载/启用状态、
        依赖声明与作用域审批，任一不满足即拒绝。

        Raises:
            ValueError: 目标插件未加载。
            PermissionError: 权限、启用状态、依赖关系或作用域审批校验失败。
        """
        if caller_plugin_id == 'system':
            if not self.get_plugin(target_plugin_id):
                raise ValueError(f"目标插件 {target_plugin_id} 未加载")
            if not self._is_enabled_plugin(target_plugin_id):
                raise PermissionError(f"目标插件 {target_plugin_id} 未启用")
            return
        if not self._context_has_permission(caller_plugin_id, permission):
            raise PermissionError(f"插件 {caller_plugin_id} 缺少权限: {permission}")
        if not self.get_plugin(target_plugin_id):
            raise ValueError(f"目标插件 {target_plugin_id} 未加载")
        if not self._is_enabled_plugin(target_plugin_id):
            raise PermissionError(f"目标插件 {target_plugin_id} 未启用")
        reverse_dependency_allowed = (
            self.plugin_depends_on(target_plugin_id, caller_plugin_id)
            and permission in {'plugin.api', 'plugin.hook'}
        )
        if (
            caller_plugin_id != target_plugin_id
            and not self.plugin_depends_on(caller_plugin_id, target_plugin_id)
            and not reverse_dependency_allowed
        ):
            raise PermissionError(f"插件 {caller_plugin_id} 与插件 {target_plugin_id} 未声明依赖关系")
        if caller_plugin_id != target_plugin_id and callable_name:
            scoped_permission = build_scoped_plugin_permission(permission, target_plugin_id, callable_name)
            reverse_scoped_permission = build_scoped_plugin_permission(permission, caller_plugin_id, callable_name)
            if not (
                self._context_has_permission(caller_plugin_id, scoped_permission)
                or (
                    permission == 'plugin.hook'
                    and self.plugin_depends_on(target_plugin_id, caller_plugin_id)
                    and self._context_has_permission(target_plugin_id, reverse_scoped_permission)
                )
            ):
                raise PermissionError(
                    f"插件 {caller_plugin_id} 缺少跨插件访问审批: {scoped_permission}"
                )

    @staticmethod
    def _validate_call_payload(args: tuple, kwargs: dict, capability: str, callable_name: str):
        """校验跨插件调用的 payload — 限制大小和序列化安全性。"""
        from src.plugin_sdk.validation import validate_payload_size, validate_serializable
        issues = []
        issues.extend(validate_payload_size(args, kwargs))
        for i, arg in enumerate(args):
            issues.extend(validate_serializable(arg, f"args[{i}]"))
        for k, v in kwargs.items():
            issues.extend(validate_serializable(v, f"kwargs[{k}]"))
        if issues:
            raise ValueError(
                f"{capability} {callable_name} payload 校验失败: "
                + "; ".join(issue.message for issue in issues)
            )

    def register_plugin_api(self, plugin_id: str, api_name: str,
                            handler: Callable, description: str = ''):
        """注册插件 API 处理器；同名注册将被覆盖。

        Raises:
            ValueError: API 名非法或 handler 不可调用。
        """
        api_name = normalize_plugin_callable_name(api_name, 'name')
        if not callable(handler):
            raise ValueError(f"插件 API {api_name} handler 不可调用")
        if plugin_id not in self._plugin_apis:
            self._plugin_apis[plugin_id] = {}
        self._plugin_apis[plugin_id][api_name] = {
            'name': api_name,
            'handler': handler,
            'description': description or '',
        }
        Log.debug(f"[Registry] 插件 {plugin_id} 注册插件 API: {api_name}")

    def unregister_plugin_api(self, plugin_id: str, api_name: str):
        """注销插件 API；该插件 API 清空时一并清理插件条目。"""
        api_name = normalize_plugin_callable_name(api_name, 'name')
        if plugin_id in self._plugin_apis:
            self._plugin_apis[plugin_id].pop(api_name, None)
            if not self._plugin_apis[plugin_id]:
                del self._plugin_apis[plugin_id]

    def get_plugin_api(self, plugin_id: str, api_name: str) -> Optional[Dict]:
        """获取指定插件 API 的注册项副本，不存在返回 None。"""
        api_name = normalize_plugin_callable_name(api_name, 'name')
        api = self._plugin_apis.get(plugin_id, {}).get(api_name)
        return dict(api) if api else None

    def get_plugin_api_names(self, plugin_id: str) -> frozenset[str]:
        """返回插件已注册的 API 名称集合。"""
        return frozenset(self._plugin_apis.get(plugin_id, ()))

    def get_all_plugin_apis(self) -> Dict[str, Dict[str, Dict]]:
        """返回按插件分组的全部插件 API 注册项深拷贝。"""
        return {
            plugin_id: {
                name: dict(api)
                for name, api in apis.items()
            }
            for plugin_id, apis in self._plugin_apis.items()
        }

    def _resolve_call(self, caller, target, permission, name):
        """解析并授权跨插件 API/Hook 调用目标，返回其注册项。

        Raises:
            PermissionError: 跨插件访问断言失败。
            ValueError: 目标插件未注册对应 API/Hook。
        """
        is_api = permission == 'plugin.api'
        entry = self.get_plugin_api(target, name) if is_api else self.get_plugin_hook(target, name)
        self._assert_cross_plugin_access(caller, target, permission, name if entry else '')
        if not entry:
            label = 'API' if is_api else 'Hook'
            raise ValueError(f"插件 {target} 未注册 {label}: {name}")
        return entry

    async def _resolve_call_async(self, caller, target, permission, name):
        """``_resolve_call`` 的异步版本；解析后复核插件上下文未变更。

        Raises:
            PermissionError: 解析期间调用方或目标插件上下文已变更。
        """
        target_context = self.get_context(target)
        caller_context = self.get_context(caller)
        entry = await database_sync_to_async(self._resolve_call)(caller, target, permission, name)
        if target_context is not self.get_context(target) or caller_context is not self.get_context(caller):
            raise PermissionError("插件上下文已变更")
        return entry

    async def invoke_plugin_event(
        self,
        source_plugin_id: str,
        target_plugin_id: str,
        event_name: str,
        handler: Callable,
        event: object,
    ):
        """在订阅方的可信上下文中调用一个已订阅的事件处理器。"""
        parent_context = get_current_invocation()
        ctx = create_invocation_context(
            caller_plugin_id=str(source_plugin_id or "system"),
            target_plugin_id=target_plugin_id,
            capability="plugin.hook",
            callable_name=event_name,
            actor_user_id=(
                parent_context.actor_user_id
                if parent_context is not None
                else None
            ),
            request_id=(
                parent_context.request_id
                if parent_context is not None
                else ""
            ),
        )
        with InvocationContextManager(ctx):
            return await self._invoke_plugin_callable_async(
                target_plugin_id,
                handler,
                event,
            )

    def _private_bulk_declared(self, target_plugin_id, api_name):
        """判断目标 API 是否为清单声明的私有批量 API。"""
        from src.apps.plugin.core.private_bulk_api import is_declared_bulk_api
        context=self.get_context(target_plugin_id)
        return is_declared_bulk_api(context.manifest if context else None,api_name)

    @staticmethod
    def _private_bulk_identity(caller_plugin_id,target_plugin_id,api_name):
        """构建私有批量调用的身份映射，供敏感输出诊断绑定使用。"""
        return {"action":f"plugin.api:{target_plugin_id}.{api_name}","caller_plugin_id":caller_plugin_id,
                "target_plugin_id":target_plugin_id,"private_bulk":True}

    def _private_bulk_spec(self, caller_plugin_id, target_plugin_id, api_name):
        """获取私有批量 API 的请求/响应 schema，并断言调用方持有批量权限。"""
        from src.apps.plugin.core.private_bulk_api import declared_bulk_api, assert_bulk_caller
        context = self.get_context(target_plugin_id)
        request,response=declared_bulk_api(context.manifest if context else None, api_name)
        if request or response:
            permission=build_scoped_plugin_permission("plugin.api.bulk",target_plugin_id,api_name)
            assert_bulk_caller(caller_plugin_id,request,response,self._context_has_permission(caller_plugin_id,permission))
        return request,response

    def _reject_non_sync_bulk(self,caller_plugin_id,target_plugin_id,api_name):
        """私有批量 API 不支持异步调用；命中时抛出脱敏后的执行错误。"""
        if self._private_bulk_declared(target_plugin_id,api_name):
            from src.apps.plugin.core.crash_dump import bind_sensitive_output_diagnostics, mark_sensitive_output_error
            from src.apps.plugin.core.sandbox import PluginExecutionError
            identity=self._private_bulk_identity(caller_plugin_id,target_plugin_id,api_name)
            with bind_sensitive_output_diagnostics(identity):
                raise mark_sensitive_output_error(PluginExecutionError(target_plugin_id,"private bulk API requires synchronous mode","PrivateBulkCallError"),identity) from None

    def _call_plugin_api_sync_impl(self,caller_plugin_id,target_plugin_id,api_name,args,kwargs,*,private):
        """跨插件 API 同步调用实现：解析、校验 payload、创建调用上下文并在沙箱执行。"""
        api = self._resolve_call(caller_plugin_id, target_plugin_id, 'plugin.api', api_name)
        request=response=None
        if private:
            request,response=self._private_bulk_spec(caller_plugin_id,target_plugin_id,api_name)
            if not (request or response) or args:
                raise ValueError("private bulk API payload invalid")
        if request:
            from src.apps.plugin.core.private_bulk_api import validate_bulk_value
            validate_bulk_value(kwargs,request)
        else:
            self._validate_call_payload(args,kwargs,'plugin.api',api_name)
        parent_context=get_current_invocation()
        ctx=create_invocation_context(caller_plugin_id=caller_plugin_id,target_plugin_id=target_plugin_id,
            capability='plugin.api',callable_name=api_name,
            actor_user_id=parent_context.actor_user_id if parent_context is not None else None,
            request_id=parent_context.request_id if parent_context is not None else "")
        with InvocationContextManager(ctx):
            result=self._invoke_plugin_callable_sync(target_plugin_id,api['handler'],*args,**kwargs)
        if response:
            from src.apps.plugin.core.private_bulk_api import validate_bulk_value
            validate_bulk_value(result,response)
        return result

    def call_plugin_api(self, caller_plugin_id: str, target_plugin_id: str,
                        api_name: str, *args, **kwargs):
        """跨插件同步 API 调用入口；私有批量 API 走脱敏错误路径。"""
        if self._private_bulk_declared(target_plugin_id,api_name):
            from src.apps.plugin.core.crash_dump import bind_sensitive_output_diagnostics, mark_sensitive_output_error
            from src.apps.plugin.core.sandbox import PluginExecutionError
            identity=self._private_bulk_identity(caller_plugin_id,target_plugin_id,api_name)
            with bind_sensitive_output_diagnostics(identity):
                try:
                    return self._call_plugin_api_sync_impl(caller_plugin_id,target_plugin_id,api_name,args,kwargs,private=True)
                except Exception as exc:
                    # Never propagate original messages or exception chains;
                    # they may contain decrypted raw artifact content.
                    retryable=read_optional_member(exc, lambda member: member.retryable, False) is True
                    retry_after=read_optional_member(exc, lambda member: member.retry_after, None)
                    if type(retry_after) is not int or not 0<=retry_after<=600:retry_after=None
                    sanitized=mark_sensitive_output_error(PluginExecutionError(target_plugin_id,"private bulk API failed","PrivateBulkCallError",
                        retryable=retryable,retry_after=retry_after),identity)
                # Raise outside the exception handler so the original raw
                # exception is not retained as __context__ on the safe error.
                args=(); kwargs={}
                raise sanitized from None
        return self._call_plugin_api_sync_impl(caller_plugin_id,target_plugin_id,api_name,args,kwargs,private=False)


    def issue_plugin_api_delegation(self, issuer_plugin_id: str, request):
        """签发只可用于一个 caller/target/API 的短期最终用户委托。"""
        from src.apps.plugin.core.invocation_delegation import (
            InvocationDelegationCodec,
            default_invocation_delegation_signing_key,
        )
        from src.apps.plugin.ports.invocation_delegation import InvocationDelegationIssueRequest

        if type(request) is not InvocationDelegationIssueRequest:
            raise TypeError("调用委托签发请求类型无效")
        if request.issuer_plugin_id != issuer_plugin_id:
            raise PermissionError("调用委托 issuer 与当前插件不匹配")
        if request.caller_plugin_id != issuer_plugin_id:
            parent_context = get_current_invocation()
            if (
                parent_context is None
                or parent_context.caller_plugin_id != request.caller_plugin_id
                or parent_context.target_plugin_id != issuer_plugin_id
            ):
                raise PermissionError("调用委托 caller 不在可信调用链中")
        self._assert_cross_plugin_access(
            request.caller_plugin_id,
            request.target_plugin_id,
            "plugin.api",
            request.api_name,
        )
        return InvocationDelegationCodec(
            default_invocation_delegation_signing_key(),
        ).issue(request)

    def call_plugin_api_delegated(
        self,
        caller_plugin_id: str,
        target_plugin_id: str,
        api_name: str,
        delegation_reference: str,
        expected_purpose: str,
        *args,
        **kwargs,
    ):
        """校验宿主签发的后台委托后，以绑定的最终用户调用目标 API。"""
        from src.apps.plugin.core.invocation_delegation import (
            InvocationDelegationCodec,
            default_invocation_delegation_signing_key,
        )

        self._reject_non_sync_bulk(caller_plugin_id,target_plugin_id,api_name)
        api = self._resolve_call(caller_plugin_id, target_plugin_id, 'plugin.api', api_name)
        self._validate_call_payload(args, kwargs, "plugin.api", api_name)
        binding = InvocationDelegationCodec(
            default_invocation_delegation_signing_key(),
        ).validate(
            delegation_reference,
            caller_plugin_id=caller_plugin_id,
            target_plugin_id=target_plugin_id,
            api_name=api_name,
            expected_purpose=expected_purpose,
        )
        parent_context = get_current_invocation()
        ctx = create_invocation_context(
            caller_plugin_id=caller_plugin_id,
            target_plugin_id=target_plugin_id,
            capability="plugin.api",
            callable_name=api_name,
            actor_user_id=binding["final_user_id"],
            project_ids=binding["project_ids"],
            request_id=parent_context.request_id if parent_context is not None else "",
            delegation_id=binding["delegation_id"],
        )
        with InvocationContextManager(ctx):
            return self._invoke_plugin_callable_sync(
                target_plugin_id,
                api["handler"],
                *args,
                **kwargs,
            )

    async def call_plugin_api_async(self, caller_plugin_id: str, target_plugin_id: str,
                                    api_name: str, *args, **kwargs):
        """跨插件异步 API 调用入口；先拒绝私有批量 API，再解析、校验并在沙箱执行。"""
        self._reject_non_sync_bulk(caller_plugin_id,target_plugin_id,api_name)
        api = await self._resolve_call_async(caller_plugin_id, target_plugin_id, 'plugin.api', api_name)
        self._validate_call_payload(args, kwargs, 'plugin.api', api_name)
        
        # 创建调用上下文（防止handler信任payload自报来源）
        parent_context = get_current_invocation()
        ctx = create_invocation_context(
            caller_plugin_id=caller_plugin_id,
            target_plugin_id=target_plugin_id,
            capability='plugin.api',
            callable_name=api_name,
            actor_user_id=parent_context.actor_user_id if parent_context is not None else None,
            request_id=parent_context.request_id if parent_context is not None else "",
        )
        
        with InvocationContextManager(ctx):
            return await self._invoke_plugin_callable_async(target_plugin_id, api['handler'], *args, **kwargs)

    def register_plugin_hook(self, plugin_id: str, hook_name: str,
                             handler: Callable, description: str = ''):
        """注册插件 Hook 处理器；同名注册将被覆盖。

        Raises:
            ValueError: Hook 名非法或 handler 不可调用。
        """
        hook_name = normalize_plugin_callable_name(hook_name, 'name')
        if not callable(handler):
            raise ValueError(f"插件 Hook {hook_name} handler 不可调用")
        if plugin_id not in self._plugin_hooks:
            self._plugin_hooks[plugin_id] = {}
        self._plugin_hooks[plugin_id][hook_name] = {
            'name': hook_name,
            'handler': handler,
            'description': description or '',
        }
        Log.debug(f"[Registry] 插件 {plugin_id} 注册插件 Hook: {hook_name}")

    def unregister_plugin_hook(self, plugin_id: str, hook_name: str):
        """注销插件 Hook；该插件 Hook 清空时一并清理插件条目。"""
        hook_name = normalize_plugin_callable_name(hook_name, 'name')
        if plugin_id in self._plugin_hooks:
            self._plugin_hooks[plugin_id].pop(hook_name, None)
            if not self._plugin_hooks[plugin_id]:
                del self._plugin_hooks[plugin_id]

    def get_plugin_hook(self, plugin_id: str, hook_name: str) -> Optional[Dict]:
        """获取指定插件 Hook 的注册项副本，不存在返回 None。"""
        hook_name = normalize_plugin_callable_name(hook_name, 'name')
        hook = self._plugin_hooks.get(plugin_id, {}).get(hook_name)
        return dict(hook) if hook else None

    def get_all_plugin_hooks(self) -> Dict[str, Dict[str, Dict]]:
        """返回按插件分组的全部插件 Hook 注册项深拷贝。"""
        return {
            plugin_id: {
                name: dict(hook)
                for name, hook in hooks.items()
            }
            for plugin_id, hooks in self._plugin_hooks.items()
        }

    def list_hook_providers(self, caller_plugin_id: str, hook_name: str) -> tuple[str, ...]:
        """列出可为调用方提供指定 Hook 的插件 ID（经跨插件授权过滤后排序返回）。"""
        hook_name = normalize_plugin_callable_name(hook_name, 'name')
        providers = []
        for plugin_id, hooks in self._plugin_hooks.items():
            if hook_name not in hooks or plugin_id == caller_plugin_id:
                continue
            try:
                self._assert_cross_plugin_access(caller_plugin_id, plugin_id, 'plugin.hook', hook_name)
            except (PermissionError, ValueError):
                continue
            providers.append(plugin_id)
        return tuple(sorted(providers))

    def _runtime_context_with_call_context(self, plugin_id: str, call_context):
        """复制插件上下文并绑定当前调用上下文为 SDK 运行时上下文。"""
        context = self.get_context(plugin_id)
        if not context:
            return None
        try:
            runtime_context = copy.copy(context)
        except Exception as exc:
            Log.warning(f"[Registry] 复制插件 {plugin_id} runtime context 失败，使用原 context: {exc}")
            runtime_context = context
        runtime_context.call_context = call_context.to_dict() if call_context is not None else None
        return runtime_context

    def trigger_plugin_hook(self, caller_plugin_id: str, target_plugin_id: str,
                            hook_name: str, *args, **kwargs):
        """跨插件同步触发 Hook：解析授权、校验 payload，
        携带调用上下文与审批委托 ID 在沙箱执行。
        """
        hook = self._resolve_call(caller_plugin_id, target_plugin_id, 'plugin.hook', hook_name)
        self._validate_call_payload(args, kwargs, 'plugin.hook', hook_name)
        
        # 创建调用上下文（防止handler信任payload自报来源）
        parent_context = get_current_invocation()
        delegation_id = _approved_hook_delegation_id(
            caller_plugin_id,
            target_plugin_id,
            hook_name,
            args,
            kwargs,
            parent_context,
        )
        ctx = create_invocation_context(
            caller_plugin_id=caller_plugin_id,
            target_plugin_id=target_plugin_id,
            capability='plugin.hook',
            callable_name=hook_name,
            actor_user_id=parent_context.actor_user_id if parent_context is not None else None,
            request_id=parent_context.request_id if parent_context is not None else "",
            delegation_id=delegation_id,
        )

        runtime_context = self._runtime_context_with_call_context(target_plugin_id, ctx)
        runtime_context_mgr = bind_sdk_context(runtime_context) if runtime_context is not None else nullcontext()

        with InvocationContextManager(ctx), runtime_context_mgr:
            return self._invoke_plugin_callable_sync(target_plugin_id, hook['handler'], *args, **kwargs)

    async def trigger_plugin_hook_async(self, caller_plugin_id: str, target_plugin_id: str,
                                        hook_name: str, *args, **kwargs):
        """``trigger_plugin_hook`` 的异步版本。"""
        hook = await self._resolve_call_async(caller_plugin_id, target_plugin_id, 'plugin.hook', hook_name)
        self._validate_call_payload(args, kwargs, 'plugin.hook', hook_name)
        
        # 创建调用上下文（防止handler信任payload自报来源）
        parent_context = get_current_invocation()
        delegation_id = _approved_hook_delegation_id(
            caller_plugin_id,
            target_plugin_id,
            hook_name,
            args,
            kwargs,
            parent_context,
        )
        ctx = create_invocation_context(
            caller_plugin_id=caller_plugin_id,
            target_plugin_id=target_plugin_id,
            capability='plugin.hook',
            callable_name=hook_name,
            actor_user_id=parent_context.actor_user_id if parent_context is not None else None,
            request_id=parent_context.request_id if parent_context is not None else "",
            delegation_id=delegation_id,
        )

        runtime_context = self._runtime_context_with_call_context(target_plugin_id, ctx)
        runtime_context_mgr = bind_sdk_context(runtime_context) if runtime_context is not None else nullcontext()

        with InvocationContextManager(ctx), runtime_context_mgr:
            return await self._invoke_plugin_callable_async(target_plugin_id, hook['handler'], *args, **kwargs)

    def _invoke_plugin_callable_sync(self, plugin_id: str, handler: Callable, *args, **kwargs):
        """同步调用插件可调用对象（``_invoke_plugin_callable_sync_impl`` 的薄包装）。"""
        return self._invoke_plugin_callable_sync_impl(plugin_id, handler, args, kwargs, False)

    def _invoke_plugin_callable_sync_impl(self, plugin_id, handler, args, kwargs, execution_grant):
        """同步执行插件可调用对象：绑定运行时上下文后经沙箱或直调执行，
        失败时捕获插件崩溃转储后重新抛出。
        """
        context = self.get_context(plugin_id)
        if not context:
            raise ValueError(f"插件 {plugin_id} 上下文不存在")
        runtime_context = self._runtime_context_with_call_context(plugin_id, get_current_invocation())
        runtime_context_mgr = bind_sdk_context(runtime_context) if runtime_context is not None else nullcontext()

        with runtime_context_mgr:
            try:
                if context.sandbox_disabled:
                    if inspect.iscoroutinefunction(handler):
                        return _run_coroutine_function_sync(handler, *args, **kwargs)
                    result = handler(*args, **kwargs)
                else:
                    sandbox = PluginSandbox()
                    with trusted_internal_imports():
                        if inspect.iscoroutinefunction(handler):
                            return _run_awaitable_sync(
                                sandbox.execute_safe_async(
                                    plugin_id,
                                    handler,
                                    *args,
                                    permissions=context.permissions,
                                    plugin_dir=context.plugin_dir,
                                    sandbox_disabled=False,
                                    **kwargs,
                                )
                            )
                        if execution_grant:
                            return sandbox._execute_dedicated_route(
                                plugin_id, execution_grant, handler, args, kwargs, context.permissions, context.plugin_dir,
                            )
                        result = sandbox.execute_safe(
                            plugin_id,
                            handler,
                            *args,
                            permissions=context.permissions,
                            plugin_dir=context.plugin_dir,
                            sandbox_disabled=False,
                            **kwargs,
                        )
                if inspect.isawaitable(result):
                    return _run_awaitable_sync(result)
                return result
            except Exception as exc:
                from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

                inv = get_current_invocation()
                capture_plugin_error_dump(
                    plugin_id,
                    exc,
                    context=PluginDumpContext(
                        phase=inv.capability if inv is not None else "plugin.callable",
                        callable_name=inv.callable_name if inv is not None else describe_plugin_callable(handler),
                        caller_plugin_id=inv.caller_plugin_id if inv is not None else "",
                        request_id=inv.request_id if inv is not None else "",
                        actor_user_id=inv.actor_user_id if inv is not None else None,
                    ),
                )
                raise

    async def _invoke_plugin_callable_async(self, plugin_id: str, handler: Callable, *args, **kwargs):
        """异步执行插件可调用对象：绑定运行时上下文后经沙箱执行，
        失败时捕获插件崩溃转储后重新抛出。
        """
        context = self.get_context(plugin_id)
        if not context:
            raise ValueError(f"插件 {plugin_id} 上下文不存在")
        runtime_context = self._runtime_context_with_call_context(plugin_id, get_current_invocation())
        runtime_context_mgr = bind_sdk_context(runtime_context) if runtime_context is not None else nullcontext()

        with runtime_context_mgr:
            try:
                if context.sandbox_disabled:
                    if inspect.iscoroutinefunction(handler):
                        return await handler(*args, **kwargs)
                    result = await database_sync_to_async(handler, thread_sensitive=False)(*args, **kwargs)
                    if inspect.isawaitable(result):
                        result = await result
                    return result

                sandbox = PluginSandbox()
                with trusted_internal_imports():
                    result = await sandbox.execute_safe_async(
                        plugin_id,
                        handler,
                        *args,
                        permissions=context.permissions,
                        plugin_dir=context.plugin_dir,
                        sandbox_disabled=False,
                        **kwargs,
                    )
                if inspect.isawaitable(result):
                    result = await result
                return result
            except Exception as exc:
                from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump_async

                inv = get_current_invocation()
                await capture_plugin_error_dump_async(
                    plugin_id,
                    exc,
                    context=PluginDumpContext(
                        phase=inv.capability if inv is not None else "plugin.callable",
                        callable_name=inv.callable_name if inv is not None else describe_plugin_callable(handler),
                        caller_plugin_id=inv.caller_plugin_id if inv is not None else "",
                        request_id=inv.request_id if inv is not None else "",
                        actor_user_id=inv.actor_user_id if inv is not None else None,
                    ),
                )
                raise

    def register_node_action(
        self,
        plugin_id: str,
        action_name: str,
        handler: Optional[Callable],
        needs_signature: bool = False,
        direction: str = 'node_to_panel',
        timeout_seconds: int = 30,
        protocol_version: int = 1,
        guarded_input: dict | None = None,
    ):
        """注册插件节点 action 契约；仅入站 action 绑定处理器。"""
        if direction not in {'panel_to_node', 'node_to_panel', 'bidirectional'}:
            raise ValueError(f"插件节点 action direction 非法: {direction}")
        if direction in {'node_to_panel', 'bidirectional'} and not callable(handler):
            raise ValueError("节点回传 action 必须绑定处理器")
        if direction == 'panel_to_node' and handler is not None:
            raise ValueError("Panel 下发 action 不得绑定宿主处理器")
        if type(timeout_seconds) is not int or not 1 <= timeout_seconds <= 3600:
            raise ValueError('节点动作 timeout_seconds 必须为 1 到 3600 的整数')
        if type(protocol_version) is not int or not 1 <= protocol_version <= 255:
            raise ValueError('节点动作协议版本非法')
        if guarded_input is not None:
            from src.apps.plugin.core.guarded_artifact_input_delivery import normalize_guarded_input_spec
            context=self.get_context(plugin_id)
            guarded_input=normalize_guarded_input_spec(guarded_input,action_name,direction,needs_signature,
                context.permissions if context is not None else ())
        if plugin_id not in self._node_actions:
            self._node_actions[plugin_id] = {}
        full_action = f"plugin:{plugin_id}:{action_name}"
        self._node_actions[plugin_id][full_action] = {
            'handler': handler,
            'needs_signature': needs_signature,
            'original_name': action_name,
            'direction': direction,
            'timeout_seconds': timeout_seconds,
            'protocol_version': protocol_version,
            **({'guarded_input':guarded_input} if guarded_input is not None else {}),
        }
        Log.debug(f"[Registry] 插件 {plugin_id} 注册节点动作: {full_action}")

    def unregister_node_action(self, plugin_id: str, action_name: str):
        """注销插件节点 action；该插件 action 清空时一并清理插件条目。"""
        if plugin_id in self._node_actions:
            full_action = f"plugin:{plugin_id}:{action_name}"
            self._node_actions[plugin_id].pop(full_action, None)
            if not self._node_actions[plugin_id]:
                del self._node_actions[plugin_id]

    def get_node_action(self, full_action: str) -> Optional[Dict]:
        """按完整 action 名（``plugin:<插件>:<动作>``）获取节点 action 注册项。

        Returns:
            注册项字典；格式非法或未注册时返回 None。
        """
        parts = full_action.split(':', 2)
        if len(parts) != 3 or parts[0] != 'plugin':
            return None
        return self._node_actions.get(parts[1], {}).get(full_action)

    def get_all_node_actions(self) -> Dict[str, Dict]:
        """合并返回全部插件的节点 action 注册表。"""
        result = {}
        for plugin_id, actions in self._node_actions.items():
            result.update(actions)
        return result

    def register_ws_route(
        self,
        plugin_id: str,
        route_path: str,
        consumer_class: type,
        required_permission: str = None,
        *,
        resource_scope: str = '',
        resource_param: str = '',
    ):
        """注册插件动态 WebSocket 路由（委托给动态 WS 路由器）。"""
        from src.apps.plugin.core.sandbox import trusted_internal_imports
        with trusted_internal_imports():
            from src.apps.plugin.core.dynamic_ws_router import get_dynamic_ws_router
            router = get_dynamic_ws_router()
        router.register_route(
            plugin_id,
            route_path,
            consumer_class,
            required_permission,
            resource_scope=resource_scope,
            resource_param=resource_param,
        )

    def unregister_ws_route(self, plugin_id: str, route_path: str = None):
        """注销插件动态 WebSocket 路由；route_path 为空时注销该插件全部路由。"""
        from src.apps.plugin.core.sandbox import trusted_internal_imports
        with trusted_internal_imports():
            from src.apps.plugin.core.dynamic_ws_router import get_dynamic_ws_router
            router = get_dynamic_ws_router()
        router.unregister_route(plugin_id, route_path)

    def register_api_route(self, plugin_id: str, path: str, handler: Callable,
                           methods: list = None, required_permission: str = 'plugin.manage',
                           *, authentication: str = 'user', max_body_bytes: int | None = None,
                           webhook_verifier: Callable[..., object] | None = None,
                           resource_scope: str = '', resource_param: str = '', download_stream: bool = False,
                           admission_class: str = 'standard'):
        """注册插件 HTTP API 路由。

        校验认证模式（user / signed_webhook）、下载流声明的前置条件、
        并发准入类别（仅允许 standard / heavy）与强签名 Webhook 的体积上限
        和验证器要求，并生成路由执行授权。

        Raises:
            ValueError: 路径、resource_scope、认证模式、admission_class 或 Webhook 声明非法。
            PermissionError: 下载流或强签名 Webhook 缺少显式权限。
        """
        authentication = str(authentication or 'user')
        normalized_methods = [str(method).upper() for method in (methods or ['GET', 'POST'])]
        clean_scope = str(resource_scope or '').strip()
        clean_admission = str(admission_class or 'standard').strip().lower()
        if clean_admission not in {'standard', 'heavy'}:
            raise ValueError(f"插件 API 路由仅允许声明 standard 或 heavy 准入类别，收到: {admission_class}")
        if clean_scope and clean_scope not in {'node', 'node_group'}:
            raise ValueError(f"不支持的插件 API resource_scope: {clean_scope}")
        if authentication not in {'user', 'signed_webhook'}:
            raise ValueError(f"不支持的插件 API 认证模式: {authentication}")
        if type(download_stream) is not bool:
            raise ValueError("download_stream declaration must be boolean")
        if download_stream:
            context = self.get_context(plugin_id)
            if (authentication!='user' or normalized_methods!=['GET'] or not required_permission
                    or '<path:' in path or context is None or 'api.route.download_stream' not in set(context.permissions or ())):
                raise PermissionError('download stream requires approved user-authenticated GET route')
        if authentication == 'signed_webhook':
            if normalized_methods != ['POST']:
                raise ValueError("强签名 Webhook 路由仅允许 POST")
            if (
                not isinstance(max_body_bytes, int)
                or isinstance(max_body_bytes, bool)
                or not 0 < max_body_bytes <= 10 * 1024 * 1024
            ):
                raise ValueError("强签名 Webhook 路由必须声明有效 max_body_bytes")
            if not callable(webhook_verifier):
                raise ValueError("强签名 Webhook 路由必须声明验证器")
            context = self.get_context(plugin_id)
            if context is not None:
                permissions = set(context.permissions or ())
                if 'api.route.signed_webhook' not in permissions:
                    raise PermissionError(
                        f"插件 {plugin_id} 缺少显式权限: api.route.signed_webhook"
                    )
        if plugin_id not in self._api_routes:
            self._api_routes[plugin_id] = []
        normalized_path = normalize_plugin_api_route_path(path)
        from src.apps.plugin.core.route_execution_policy import registered_route_execution_grant
        grant = registered_route_execution_grant(
            plugin_id=plugin_id, path=normalized_path,
            permission=required_permission or 'plugin.manage',
            handler=handler, methods=normalized_methods, authentication=authentication,
            resource_scope=clean_scope,
        )
        self._api_routes[plugin_id].append({
            'path': normalized_path,
            'handler': handler,
            'methods': normalized_methods,
            'required_permission': (
                None if authentication == 'signed_webhook'
                else required_permission or 'plugin.manage'
            ),
            'authentication': authentication,
            'max_body_bytes': max_body_bytes,
            'webhook_verifier': webhook_verifier,
            'resource_scope': clean_scope,
            'resource_param': str(resource_param or '').strip(),
            'admission_class': clean_admission,
            **({'download_stream':True} if download_stream else {}),
            **({'_execution_grant': grant} if grant else {}),
        })

    def get_all_api_routes(self) -> Dict[str, List[Dict]]:
        """返回按插件分组的全部 HTTP 路由注册表。"""
        return dict(self._api_routes)

    def invoke_plugin_route_handler(
        self,
        plugin_id: str,
        handler: Callable[..., object],
        request: object,
        **route_kwargs: object,
    ) -> object:
        """通过受控插件上下文执行 HTTP 路由处理器。

        动态 HTTP 路由与插件 API、Hook 一样必须由宿主创建可信调用上下文，
        并同时绑定 SDK 运行时上下文和沙箱。禁止路由层绕过 Registry 直接执行
        插件函数，否则插件 SDK 无法安全取得当前宿主能力。
        """
        if not callable(handler):
            raise ValueError(f"插件 {plugin_id} 路由处理器不可调用")
        context = self.get_context(plugin_id)
        if context is None:
            raise ValueError(f"插件 {plugin_id} 上下文不存在")
        callable_name = describe_plugin_callable(handler)
        from src.apps.core.business_logs.execution_binding import BINDING as binding
        if binding is not None and plugin_id == binding.owner:
            from src.apps.core.business_logs.execution_search import trusted_execution_log_route_name
            trusted_name = trusted_execution_log_route_name(
                self._api_routes.get(plugin_id, ()), handler, request, route_kwargs,
            )
            if trusted_name:
                callable_name = trusted_name
            elif callable_name in {binding.history, binding.context, binding.export,
                                   binding.create, binding.events, binding.cancel}:
                callable_name = "execution_log_unbound"
        route_context = create_invocation_context(
            caller_plugin_id='system',
            target_plugin_id=plugin_id,
            capability='plugin.route',
            callable_name=callable_name,
            actor_user_id=get_user_id_from_request(request),
        )
        from src.apps.plugin.core.declared_download_stream import bind_download_ticket_request
        from src.apps.plugin.core.route_execution_policy import select_route_execution_grant
        execution_grant = select_route_execution_grant(
            plugin_id=plugin_id, handler=handler, context=context,
            actor_user_id=route_context.actor_user_id, request=request, route_kwargs=route_kwargs,
            routes=self._api_routes.get(plugin_id, ()),
        )
        if not context.sandbox_disabled and not inspect.iscoroutinefunction(handler):
            from src.apps.performance.db_connections import release_idle_connection

            release_idle_connection()
        with InvocationContextManager(route_context), bind_download_ticket_request(request):
            if execution_grant:
                result = self._invoke_plugin_callable_sync_impl(plugin_id, handler, (request,), route_kwargs, execution_grant)
            else:
                result = self._invoke_plugin_callable_sync(plugin_id,handler,request,**route_kwargs)
        # Only a trusted host search result from the exact authenticated route may
        # bypass the binary-only plugin download supervisor.
        if binding and plugin_id == binding.owner and route_context.callable_name == binding.events:
            from src.apps.core.business_logs.execution_search import SearchStreamRequest, materialize_search_stream
            if type(result) is SearchStreamRequest:
                return materialize_search_stream(result, registry=self, owner=plugin_id,
                    invocation=route_context, request=request, route_kwargs=route_kwargs)
        from django.http import StreamingHttpResponse
        if isinstance(result,StreamingHttpResponse):
            from src.apps.plugin.core.declared_download_stream import supervise_download_stream
            return supervise_download_stream(self,plugin_id,context,route_context,handler,request,result)
        return result

    def plugin_action_needs_signature(self, full_action: str) -> bool:
        """判断节点 action 是否要求消息签名。"""
        action = self.get_node_action(full_action)
        return bool(action and action.get('needs_signature'))

    def register_frontend_component(self, plugin_id: str, component_name: str,
                                     component_type: str, entry_file: str,
                                     route_path: str = '', menu_title: str = '',
                                     menu_icon: str = '', menu_order: int = 0,
                                     props: dict = None, title: str = '',
                                     icon: str = '', required_permission=None,
                                     dashboard: dict = None,
                                     frontend_dependencies: list = None,
                                     styles: list = None,
                                     scripts: list = None,
                                     menu_section: str = '',
                                     menu_parent: str = '',
                                     menu_title_key: str = '',
                                     menu_parent_title: str = '',
                                     menu_parent_title_key: str = '',
                                     menu_parent_icon: str = '',
                                     menu_parent_order: int | None = None,
                                     menu_active_route: str = ''):
        """注册插件前端组件声明（页面/仪表盘等）。

        规范化入口文件、依赖与样式资源，拒绝 scripts 额外脚本声明，
        计算菜单策略违规；dashboard 类型组件同时注册仪表盘模块。
        """
        if plugin_id not in self._frontend_components:
            self._frontend_components[plugin_id] = []
        component_type = str(component_type or 'widget').strip() or 'widget'
        title = str(title or menu_title or component_name or '').strip()
        icon = str(icon or menu_icon or '').strip()
        dashboard_meta = normalize_dashboard_definition({
            **(dashboard or {}),
            'title': (dashboard or {}).get('title') or title,
            'icon': (dashboard or {}).get('icon') or icon,
            'order': (dashboard or {}).get('order', menu_order),
        }) if component_type == 'dashboard' else {}
        entry_file = str(entry_file or '').strip()
        normalized_dependencies = normalize_frontend_dependencies(frontend_dependencies)
        normalized_styles = normalize_frontend_asset_files(styles, ('.css',))
        # 宿主前端运行时拒绝加载插件额外脚本资源（安全策略）；注册表为唯一
        # 聚合点，在此拒绝声明，保证清单校验漏网时也不会把 scripts 下发给前端。
        if scripts:
            raise ValueError(
                f"前端组件 {component_name} 不允许声明 scripts 额外脚本资源"
            )
        normalized_scripts: list = []
        component = {
            'component_name': component_name,
            'component_type': component_type,
            'entry_file': normalize_frontend_entry_file(entry_file) if entry_file else '',
            'route_path': route_path,
            'menu_title': menu_title,
            'menu_icon': menu_icon,
            'menu_order': menu_order,
            'menu_section': str(menu_section or '').strip(),
            'menu_parent': str(menu_parent or '').strip(),
            'menu_title_key': str(menu_title_key or '').strip(),
            'menu_parent_title': str(menu_parent_title or '').strip(),
            'menu_parent_title_key': str(menu_parent_title_key or '').strip(),
            'menu_parent_icon': str(menu_parent_icon or '').strip(),
            'menu_parent_order': menu_parent_order,
            'menu_active_route': str(menu_active_route or '').strip(),
            'title': title,
            'icon': icon,
            'props': props or {},
            'required_permission': required_permission or '',
            'dashboard': dashboard_meta,
            'frontend_dependencies': normalized_dependencies,
            'styles': normalized_styles,
            'scripts': normalized_scripts,
        }
        # 违规组件仍注册（页面路由可达），但被菜单目录排除并在插件详情标红
        component['menu_policy_violations'] = self._menu_policy_violations(plugin_id, component)
        self._frontend_components[plugin_id].append(component)
        if component_type == 'dashboard':
            self.register_dashboard_module(
                plugin_id,
                module_type=(dashboard or {}).get('moduleType') or (dashboard or {}).get('module_type') or f"plugin.{plugin_id}.{component_name}",
                component_name=component_name,
                entry_file=component['entry_file'],
                title=dashboard_meta.get('title') or title or component_name,
                icon=dashboard_meta.get('icon') or icon or 'mdi-view-dashboard-outline',
                color=(dashboard or {}).get('color') or 'primary',
                category=(dashboard or {}).get('category') or 'plugin',
                required_permission=required_permission or '',
                props=props or {},
                dashboard=dashboard or {},
            )

    def get_all_frontend_components(self) -> Dict[str, List[Dict]]:
        """返回按插件分组的组件声明，并补齐前端资源版本。

        前端运行时用 ``pluginId:frontendVersion:fileName`` 作为 SFC 源码的
        进程内缓存键。组件声明通常不写版本，键里那一项恒为空串，于是插件前端
        更新后浏览器仍复用旧组件——用户必须整页刷新才看得到改动。这里在返回
        时用插件版本兜底，插件升级即自动失效缓存。

        Returns:
            插件 ID 到组件列表的映射。
        """
        result: Dict[str, List[Dict]] = {}
        for plugin_id, components in self._frontend_components.items():
            plugin = self._plugins.get(plugin_id)
            fallback = str(read_optional_member(plugin, lambda member: member.version, '') or '').strip()
            enriched: List[Dict] = []
            for component in components:
                entry = dict(component)
                if not str(entry.get('frontend_version') or '').strip():
                    entry['frontend_version'] = fallback
                enriched.append(entry)
            result[plugin_id] = enriched
        return result

    def _menu_policy_violations(self, plugin_id: str, component: Dict) -> List[str]:
        """校验声明了菜单标题的组件，返回其菜单声明违规信息（空列表表示合法）。

        跨分组一致性以该插件此前已通过校验的菜单分组集合为基线；
        违规组件仍会注册（页面路由不受影响），但会被菜单目录排除并在插件详情标红。
        """
        from src.apps.plugin.core.menu_policy import validate_menu_component

        if not str(component.get('menu_title') or '').strip():
            return []
        valid_sections = [
            str(comp.get('menu_section') or '').strip()
            for comp in self._frontend_components.get(plugin_id, [])
            if comp.get('menu_title') and not comp.get('menu_policy_violations')
        ]
        return validate_menu_component(plugin_id, component, valid_sections)

    def get_menu_policy_issues(self) -> Dict[str, List[str]]:
        """汇总全部插件的菜单声明违规信息，供插件详情页与运维排查使用。"""
        issues: Dict[str, List[str]] = {}
        for plugin_id, components in self._frontend_components.items():
            plugin_issues = [
                message
                for comp in components
                for message in (comp.get('menu_policy_violations') or [])
            ]
            if plugin_issues:
                issues[plugin_id] = plugin_issues
        return issues

    def register_dashboard_module(self, plugin_id: str, module_type: str,
                                  component_name: str, entry_file: str,
                                  title: str = '', icon: str = '',
                                  color: str = 'primary', category: str = 'plugin',
                                  required_permission=None, props: dict = None,
                                  dashboard: dict = None):
        """注册仪表盘模块声明；校验 moduleType 非空且唯一，
        并规范化入口、布局约束、展示属性与展示模式。

        Raises:
            ValueError: moduleType 为空、重复或入口文件非法。
        """
        module_type = str(module_type or '').strip()
        if not module_type:
            raise ValueError("仪表盘模块 moduleType 不能为空")
        if module_type in self._dashboard_modules:
            raise ValueError(f"仪表盘模块 moduleType 已存在: {module_type}")
        dashboard = dashboard or {}
        entry_file = normalize_frontend_entry_file(entry_file)
        layout_constraints = normalize_dashboard_layout_constraints(dashboard)
        presentation = normalize_dashboard_presentation(icon, color)
        display_modes = normalize_dashboard_display_modes(dashboard.get('displayModes') or dashboard.get('display_modes'))
        self._dashboard_modules[module_type] = {
            'moduleType': module_type,
            'plugin_id': plugin_id,
            'component_name': component_name,
            'entry_file': entry_file,
            'title': title or component_name,
            'icon': presentation['icon'],
            'color': presentation['color'],
            'category': category or 'plugin',
            'required_permission': required_permission or '',
            'props': props or {},
            'layoutConstraints': layout_constraints,
            'displayModes': display_modes,
        }

    # 已启用插件集合缓存（5秒TTL，状态变更时主动失效）
    _ENABLED_PLUGINS_CACHE_TTL: float = 5.0

    def _get_enabled_plugins(self) -> set:
        """获取已启用插件名称集合，带短时缓存避免重复DB查询"""
        now = time.monotonic()
        if (
            self._enabled_plugins_cache is not None
            and now - self._enabled_plugins_cache_ts < self._ENABLED_PLUGINS_CACHE_TTL
        ):
            return self._enabled_plugins_cache
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            self._enabled_plugins_cache = set(
                PluginModel.objects.filter(status='enabled').values_list('name', flat=True)
            )
        except Exception as exc:
            Log.warning(f"[Registry] 读取已启用插件列表失败: {exc}")
            self._enabled_plugins_cache = self._enabled_plugins_cache or set()
        self._enabled_plugins_cache_ts = now
        return self._enabled_plugins_cache

    def invalidate_enabled_plugins_cache(self):
        """主动失效已启用插件缓存，在插件状态变更时调用"""
        self._enabled_plugins_cache = None
        self._enabled_plugins_cache_ts = 0.0
        self._enabled_plugins_obj_cache = None
        self._enabled_plugins_obj_cache_ts = 0.0

    def _get_enabled_plugins_dict(self) -> Dict:
        """获取已启用插件对象字典（name→Plugin），带短时缓存"""
        now = time.monotonic()
        if (
            self._enabled_plugins_obj_cache is not None
            and now - self._enabled_plugins_obj_cache_ts < self._ENABLED_PLUGINS_CACHE_TTL
        ):
            return self._enabled_plugins_obj_cache
        try:
            from src.apps.plugin.models import Plugin as PluginModel
            self._enabled_plugins_obj_cache = {
                plugin.name: plugin
                for plugin in PluginModel.objects.filter(status='enabled')
            }
        except Exception as exc:
            Log.warning(f"[Registry] 读取已启用插件列表失败: {exc}")
            self._enabled_plugins_obj_cache = self._enabled_plugins_obj_cache or {}
        self._enabled_plugins_obj_cache_ts = now
        return self._enabled_plugins_obj_cache

    def get_dashboard_modules(self) -> List[Dict]:
        """返回已启用插件的仪表盘模块声明副本。"""
        enabled_plugins = self._get_enabled_plugins()
        return [
            dict(item)
            for item in self._dashboard_modules.values()
            if item.get('plugin_id') in enabled_plugins
        ]

    def register_config_entry(self, plugin_id: str, component_name: str,
                              entry_file: str, title: str = '', icon: str = '',
                              props: dict = None, required_permission='setting.manage',
                              frontend_dependencies: list = None,
                              title_key: str = ''):
        """注册插件配置入口声明（规范化后存入注册表）。"""
        self._config_entries[plugin_id] = normalize_config_entry_definition(plugin_id, {
            'name': component_name,
            'entry': entry_file,
            'title': title,
            'title_key': title_key,
            'icon': icon,
            'props': props or {},
            'required_permission': required_permission,
            'frontend_dependencies': frontend_dependencies,
        })

    def get_config_entry(self, plugin_id: str) -> Optional[Dict]:
        """获取插件配置入口声明副本，未注册返回 None。"""
        entry = self._config_entries.get(plugin_id)
        return dict(entry) if entry else None

    def get_all_config_entries(self) -> Dict[str, Dict]:
        """返回按插件分组的全部配置入口声明副本。"""
        return {
            plugin_id: dict(entry)
            for plugin_id, entry in self._config_entries.items()
        }

    def get_config_entries_for_enabled_plugins(self) -> List[Dict]:
        """返回已启用插件的配置入口声明，按标题排序。"""
        enabled_plugins = self._get_enabled_plugins()
        result = []
        for plugin_id, entry in self._config_entries.items():
            if plugin_id not in enabled_plugins:
                continue
            result.append(dict(entry))
        result.sort(key=lambda item: item.get('title', item.get('plugin_id', '')))
        return result

    def get_frontend_components_for_menu(self) -> List[Dict]:
        """返回已启用插件中带菜单声明且无策略违规的组件，按菜单顺序排序。"""
        enabled_plugins = self._get_enabled_plugins()
        result = []
        for plugin_id, components in self._frontend_components.items():
            if plugin_id not in enabled_plugins:
                continue
            for comp in components:
                if comp.get('menu_title') and not comp.get('menu_policy_violations'):
                    result.append({
                        'plugin_id': plugin_id,
                        **comp,
                    })
        result.sort(key=lambda x: x.get('menu_order', 0))
        return result

    def get_frontend_components_by_type(self, component_type: str) -> List[Dict]:
        """返回已启用插件中指定类型的组件，按菜单顺序排序。"""
        enabled_plugins = self._get_enabled_plugins()
        result = []
        for plugin_id, components in self._frontend_components.items():
            if plugin_id not in enabled_plugins:
                continue
            for comp in components:
                if comp.get('component_type') != component_type:
                    continue
                result.append({
                    'plugin_id': plugin_id,
                    **comp,
                })
        result.sort(key=lambda x: x.get('menu_order', 0))
        return result

    def get_dashboard_modules_for_enabled_plugins(self) -> List[Dict]:
        """返回已启用插件的仪表盘组件并补齐模块信息，按仪表盘 order 排序。"""
        enabled_plugins = self._get_enabled_plugins_dict()
        result = []
        for plugin_id, components in self._frontend_components.items():
            if plugin_id not in enabled_plugins:
                continue
            db_plugin = enabled_plugins[plugin_id]
            plugin_name = db_plugin.manifest.get('name', plugin_id) if db_plugin.manifest else plugin_id
            for comp in components:
                if comp.get('component_type') != 'dashboard':
                    continue
                module = {
                    'module_id': f"{plugin_id}:{comp.get('component_name')}",
                    'plugin_id': plugin_id,
                    'plugin_name': plugin_name,
                    **comp,
                }
                dashboard = dict(module.get('dashboard') or {})
                dashboard.setdefault('title', module.get('title') or module.get('component_name'))
                dashboard.setdefault('icon', module.get('icon') or 'mdi-view-dashboard-outline')
                module['dashboard'] = dashboard
                result.append(module)
        result.sort(key=lambda item: (
            int((item.get('dashboard') or {}).get('order') or 0),
            item.get('plugin_name') or item.get('plugin_id'),
            item.get('component_name') or '',
        ))
        return result

    def store_plugin_module(self, plugin_id: str, module_name: str):
        """记录插件主模块名（注销时用于清理其 Python 模块缓存）。"""
        self._plugin_modules[plugin_id] = module_name

    def register_screen_hook(self, plugin_id: str, hook_type: str, config) -> None:
        """注册大屏 Hook（委托给 ScreenHookRegistry）"""
        from src.apps.screen.hooks.registry import ScreenHookRegistry
        ScreenHookRegistry().register_hook(plugin_id, hook_type, config)

    def unregister_plugin_screen_hooks(self, plugin_id: str) -> None:
        """注销插件的大屏 Hook"""
        from src.apps.screen.hooks.registry import ScreenHookRegistry
        ScreenHookRegistry().unregister_plugin(plugin_id)
