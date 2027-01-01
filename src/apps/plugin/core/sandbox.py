"""插件沙箱模块：导入守卫、运行期守卫、静态 AST 扫描与受限执行。

为插件代码提供以下安全边界：

- 导入守卫：按插件权限拦截未授权模块导入（_PluginImportFinder）；
- 运行期守卫：对危险 builtins / os / asyncio 调用打补丁并在插件执行上下文中校验；
- 静态扫描：ASTValidator 在插件加载期检测禁止导入、危险属性与反射调用；
- 受限执行：PluginSandbox 提供超时、并发槽位背压与错误归一化。
"""
import ast
import asyncio
import inspect
import builtins
import contextlib
import hashlib
import io
import os
import re
import threading
import sys
import sysconfig
import traceback
from collections import OrderedDict
from collections.abc import MutableMapping
from concurrent.futures import ThreadPoolExecutor, TimeoutError as FutureTimeoutError
from contextvars import ContextVar, copy_context
from time import monotonic
from typing import Any, Callable, Dict, List, Optional, Set

from django.db import close_old_connections
from src.apps.plugin.core.file_paths import check_data_dir, plugin_data_root
from django.conf import settings

try:
    import fcntl
except ImportError:  # pragma: no cover - Tenon 的受支持平台均为 Unix
    fcntl = None

from src.util.logger import Log


def _close_worker_connections():
    """关闭工作线程中的过期数据库连接，避免跨线程复用连接。"""
    close_old_connections()

try:
    from RestrictedPython import compile_restricted, safe_globals
    from RestrictedPython.Eval import default_guarded_getiter, default_guarded_getitem
    from RestrictedPython.Guards import (
        guarded_iter_unpack_sequence,
        guarded_unpack_sequence,
    )
    from RestrictedPython.PrintCollector import PrintCollector
    RESTRICTED_PYTHON_AVAILABLE = True
except ImportError:
    RESTRICTED_PYTHON_AVAILABLE = False
    Log.warning("[PluginSandbox] RestrictedPython 未安装，插件沙箱将使用降级模式（安全性较低）")

from src.apps.plugin.permissions import (
    BLOCKED_MODULES_BASE, BLOCKED_MODULES_NETWORK,
    get_blocked_modules_for_permissions, permission_matches,
)

# 插件同步执行器的容量参数。同步执行器是全局单例，直接决定 Panel 在突发
# HTTP 并发下能否平滑排队而不是成片失败：
# - PLUGIN_SYNC_WORKERS：实际并发执行线程数；
# - PLUGIN_SYNC_QUEUE_DEPTH：允许在槽位外等待的请求数；
# - PLUGIN_SYNC_QUEUE_TIMEOUT_SECONDS：排队超时，超时视为容量耗尽并由路由层
#   翻译为 503 + Retry-After，而不是 500。
PLUGIN_SYNC_WORKERS = 16
PLUGIN_SYNC_QUEUE_DEPTH = 64
PLUGIN_SYNC_QUEUE_TIMEOUT_SECONDS = 5.0
PLUGIN_SYNC_CAPACITY_ERROR_TYPE = "ExecutionCapacityError"
PLUGIN_SYNC_CAPACITY_RETRY_AFTER = 1
_JOB_LOG_EXPORT_SLOTS = threading.BoundedSemaphore(2)
_JOB_LOG_EXPORT_SANDBOX_TIMEOUT = 105


BLOCKED_OS_FUNCTIONS = {
    'system', 'popen', 'execv', 'execve', 'spawnv', 'spawnve',
    'fork', 'forkpty', 'wait', 'waitpid', 'wait3', 'wait4',
    'kill', 'killpg', 'nice', 'setuid', 'setgid', 'setreuid',
    'setregid', 'setsid', 'setpgid', 'setpgrp',
    # 进程环境对插件不可见：运行期守卫已拦这些调用，静态扫描也必须同步拦，
    # 否则插件会在沙箱内静默拿到空值并降级（如公网路径退回默认值）。
    'getenv', 'putenv', 'unsetenv',
}

SAFE_DJANGO_PATHS = {
    'django.utils',
    'django.core.paginator',
}

SAFE_PLUGIN_PATHS = {
    'src.apps.plugin.base',
}

# 插件 SDK — 插件应从这里导入，不要直接导入 util.* 等内部模块
SAFE_SDK_PATHS = {
    'src.plugin_sdk',
}

# 向后兼容：旧插件仍可导入这些 util 模块，新插件应使用 src.plugin_sdk
SAFE_UTIL_PATHS_COMPAT = {
    'src.util.logger', 'src.util.result', 'src.util.response_serializers', 'src.util.Request',
    'src.util.jsonEncoder', 'src.util.messages',
}

SENSITIVE_INTERNAL_PATHS = {
    'django.db',
    'django.db.models',
    'django.apps',
    'django.contrib.admin',
    'src.apps.plugin.models',
    'src.apps.plugin.core.definitions',
    # 插件系统内部模块不对插件开放直接导入，插件只能经 SDK 访问系统能力
    'src.apps.plugin.core.manager',
    'src.apps.plugin.core.database',
    'src.apps.plugin.core.loader',
    'src.apps.plugin.core.registry',
    'src.apps.plugin.core.sandbox',
    'src.apps.plugin.core.secrets',
    'src.apps.plugin.ports',
    'src.apps.setting',
    'src.apps.permission_manager',
    'src.apps.audit',
}

SAFE_BUSINESS_IMPORTS = {
    'src.apps.screen': ('screen.hook', 'screen.transform_data', 'screen.inject_panel', 'screen.inject_stat'),
}

INTERNAL_IMPORT_PERMISSIONS = SAFE_BUSINESS_IMPORTS

_sync_depth = ContextVar("plugin_sync_depth", default=0)
_sync_deadline = ContextVar("plugin_sync_deadline", default=None)
_plugin_context: ContextVar = ContextVar('plugin_context', default=None)
_runtime_guard_active: ContextVar = ContextVar('runtime_guard_active', default=False)
_policy_path_resolution: ContextVar = ContextVar('policy_path_resolution', default=False)
_trusted_internal_import: ContextVar = ContextVar('trusted_internal_import', default=False)
_third_party_caller: ContextVar = ContextVar('_third_party_caller', default=False)
_runtime_guard_patch_lock = threading.Lock()
_runtime_guard_patches_installed = False
ORIGINAL_EXEC = builtins.exec
ORIGINAL_IMPORT = builtins.__import__
ORIGINAL_GETATTR = builtins.getattr


def _matches_module(name: str, blocked_name: str) -> bool:
    """判断模块名是否等于被禁模块名或是其子模块。"""
    return name == blocked_name or name.startswith(f'{blocked_name}.')


def _is_module_blocked(fullname: str, blocked_modules: Set[str]) -> bool:
    """判断模块名是否命中任一被禁模块。"""
    return any(_matches_module(fullname, blocked) for blocked in blocked_modules)


_CRITICAL_BLOCKED = None


def _get_critical_blocked():
    """惰性加载并缓存关键被禁模块集合。"""
    global _CRITICAL_BLOCKED
    if _CRITICAL_BLOCKED is None:
        from src.apps.plugin.permissions import get_critical_blocked_modules
        _CRITICAL_BLOCKED = get_critical_blocked_modules()
    return _CRITICAL_BLOCKED


class _PluginImportFinder:
    """sys.meta_path 导入 finder：按当前插件上下文与权限拦截未授权导入。"""

    def __init__(self):
        """初始化 finder 并缓存基础被禁模块集合。"""
        self._base_blocked = set(BLOCKED_MODULES_BASE)

    def find_spec(self, fullname, path, target=None):
        """导入守卫入口：校验当前插件上下文是否允许导入目标模块。

        Args:
            fullname: 被导入模块的完整名称。
            path: 包导入的搜索路径。
            target: 导入机制传入的目标模块提示。

        Returns:
            始终返回 None 以交由默认导入机制处理；需要拦截时抛异常。

        Raises:
            ImportError: 插件无权导入目标模块时。
        """
        ctx = _plugin_context.get()
        if ctx is None:
            return None

        if _trusted_internal_import.get() and not _called_from_plugin_frame():
            return None

        plugin_id = ctx.get('plugin_id', 'unknown')
        permissions = ctx.get('permissions', [])

        critical = _get_critical_blocked()
        if _is_module_blocked(fullname, critical):
            Log.warning(f"[PluginSandbox] 插件 {plugin_id} 尝试导入危险模块: {fullname}")
            raise ImportError(f"插件无权导入模块: {fullname}")

        if not (_third_party_caller.get() and 'package.import' in permissions):
            blocked = get_blocked_modules_for_permissions(permissions)
            if _is_module_blocked(fullname, blocked):
                Log.warning(f"[PluginSandbox] 插件 {plugin_id} 尝试导入被禁止的模块: {fullname}")
                raise ImportError(f"插件无权导入模块: {fullname}")

        if _is_internal_host_module(fullname):
            if not self._is_safe_internal_import(fullname, permissions):
                Log.warning(f"[PluginSandbox] 插件 {plugin_id} 尝试导入受限模块: {fullname}")
                raise ImportError(f"插件无权直接导入: {fullname}")

        return None

    def _matches_prefix(self, name: str, prefix: str) -> bool:
        """判断模块名是否等于给定前缀或是其子模块。"""
        return name == prefix or name.startswith(f'{prefix}.')

    def _is_sensitive_internal_import(self, name: str) -> bool:
        """判断模块名是否属于不对插件开放的敏感内部路径。"""
        return any(self._matches_prefix(name, item) for item in SENSITIVE_INTERNAL_PATHS)

    def _is_public_internal_import(self, name: str, permissions: List[str]) -> bool:
        """判断内部宿主模块是否允许插件导入（公开白名单 + 权限校验）。"""
        for prefix, required_permissions in SAFE_BUSINESS_IMPORTS.items():
            if self._matches_prefix(name, prefix):
                return _has_any_permission(permissions, required_permissions)
        if self._is_sensitive_internal_import(name):
            return False
        for safe in SAFE_PLUGIN_PATHS:
            if self._matches_prefix(name, safe):
                return True
        for safe in SAFE_DJANGO_PATHS:
            if self._matches_prefix(name, safe):
                return True
        # 插件 SDK（推荐）
        for safe in SAFE_SDK_PATHS:
            if self._matches_prefix(name, safe):
                return True
        # 向后兼容旧 util 导入
        for safe in SAFE_UTIL_PATHS_COMPAT:
            if self._matches_prefix(name, safe):
                return True
        if name in ('util', 'src.util', 'src'):
            return True
        return False

    def _get_current_plugin_id(self) -> str:
        """返回当前上下文的插件 ID；无上下文时返回 unknown。"""
        ctx = _plugin_context.get()
        return ctx.get('plugin_id', 'unknown') if ctx else 'unknown'

    def _is_safe_internal_import(self, name: str, permissions: List[str]) -> bool:
        """判断内部导入是否被受信导入标记或公开白名单放行。"""
        if _trusted_internal_import.get():
            return True
        return self._is_public_internal_import(name, permissions)


_plugin_import_guard = _PluginImportFinder()
_guard_installed = False
_execution_guard_lock = threading.RLock()
_execution_guard_leases = 0
_execution_guard_owns_installation = False


def install_import_guard():
    """确保插件导入守卫位于 ``sys.meta_path``。

    标志位只表示"我们安装过"，不能作为"仍在 meta_path 中"的依据：测试或
    第三方代码可能直接改写 ``sys.meta_path``。这里每次都做一次成员校验，
    避免标志位与真实状态分裂后守卫静默失效。

    与 ``_execution_import_guard`` 共用同一把锁：后者在同一临界区内读写
    ``_guard_installed`` 与 ``sys.meta_path``，不加锁会让并发的安装与租约
    卸载互相覆盖，留下标志位与真实状态不一致的悬挂守卫。
    """
    global _guard_installed
    with _execution_guard_lock:
        if _plugin_import_guard not in sys.meta_path:
            sys.meta_path.insert(0, _plugin_import_guard)
        _guard_installed = True


def uninstall_import_guard():
    """把插件导入守卫移出 ``sys.meta_path``。

    与 ``install_import_guard`` 对称，这里也以 ``sys.meta_path`` 的真实成员
    关系为准，而不是先看标志位。标志位与真实状态分裂时（例如并发执行期间
    另一个调用已卸载），只看标志位会把守卫遗留在 ``meta_path`` 中，形成悬挂
    finder：此后 ``install`` 因成员已存在而跳过，``activate`` 看似成功却仍
    处于旧的守卫实例上。
    """
    global _guard_installed
    with _execution_guard_lock:
        if _plugin_import_guard in sys.meta_path:
            sys.meta_path.remove(_plugin_import_guard)
        _guard_installed = False


@contextlib.contextmanager
def _execution_import_guard():
    """为并发插件调用持有进程级 import guard，直到最后一个调用结束。"""
    global _execution_guard_leases, _execution_guard_owns_installation
    with _execution_guard_lock:
        if _execution_guard_leases == 0:
            _execution_guard_owns_installation = not _guard_installed
            if _execution_guard_owns_installation:
                install_import_guard()
        _execution_guard_leases += 1
    try:
        yield
    finally:
        with _execution_guard_lock:
            _execution_guard_leases -= 1
            if _execution_guard_leases == 0:
                owns_installation = _execution_guard_owns_installation
                _execution_guard_owns_installation = False
                if owns_installation:
                    uninstall_import_guard()


def enter_plugin_context(plugin_id: str, permissions: Optional[List[str]] = None,
                         plugin_dir: str = None, sandbox_disabled: bool = False):
    """设置当前插件执行上下文（ID、权限、目录、沙箱开关），返回用于恢复的令牌。"""
    return _plugin_context.set({
        'plugin_id': plugin_id,
        'permissions': permissions or [],
        'plugin_dir': plugin_dir,
        'sandbox_disabled': sandbox_disabled,
    })


def exit_plugin_context(token=None):
    """退出插件上下文：有令牌时按令牌恢复，否则直接清空。"""
    if token is not None:
        _plugin_context.reset(token)
    else:
        _plugin_context.set(None)


def current_plugin_id() -> str:
    """返回当前沙箱插件 ID；不在插件上下文时返回空串。"""
    ctx = _plugin_context.get()
    if not ctx:
        return ""
    return str(ctx.get('plugin_id') or "")


def _active_runtime_context() -> Optional[Dict[str, Any]]:
    """返回当前生效的运行时守卫上下文；守卫未激活或沙箱关闭时返回 None。"""
    if not _runtime_guard_active.get():
        return None
    ctx = _plugin_context.get()
    if ctx is None or ctx.get('sandbox_disabled', False):
        return None
    return ctx


def _is_authorized_dependency_import(ctx, caller_globals=None) -> bool:
    """判断调用是否来自已授权第三方依赖的导入执行栈。"""
    plugin_id = ctx.get('plugin_id', 'unknown') if ctx else 'unknown'
    module_name = caller_globals.get('__name__', '') if isinstance(caller_globals, dict) else ''
    root_module = module_name.split('.', 1)[0]
    dependency_module = bool(
        module_name
        and root_module not in {'apps', 'middleware', 'consumers', 'util', 'plugins', '__main__'}
        and not _is_module_blocked(module_name, _get_critical_blocked())
        and not _is_plugin_import_caller(caller_globals, plugin_id)
    )
    return bool(
        ctx is not None
        and _has_permission(ctx.get('permissions', []), 'package.import')
        and (
            (_third_party_caller.get() and not _is_plugin_import_caller(caller_globals, plugin_id))
            or dependency_module
        )
    )


def _blocked_runtime_call_factory(original_func, name: str):
    """构造危险函数调用的拦截包装器（插件上下文内拒绝，宿主路径放行）。"""

    def _inner(*args, **kwargs):
        """包装体：守卫未激活或调用方可信时透传，插件帧调用则抛 PermissionError。

        Args:
            *args: 原调用的位置参数。
            **kwargs: 原调用的关键字参数。

        Returns:
            原函数的返回值。

        Raises:
            PermissionError: 插件帧调用危险函数时。
        """
        if not _runtime_guard_active.get():
            if name == 'eval' and len(args) == 1 and not kwargs:
                try:
                    caller = sys._getframe(1)
                except ValueError:
                    caller = None
                if caller is not None:
                    return original_func(args[0], caller.f_globals, caller.f_locals)
            return original_func(*args, **kwargs)
        try:
            caller_globals = sys._getframe(1).f_globals
        except ValueError:
            caller_globals = None
        if _trusted_internal_import.get() and not _called_from_plugin_frame(caller_globals):
            return original_func(*args, **kwargs)
        ctx = _plugin_context.get()
        if _is_authorized_dependency_import(ctx, caller_globals):
            return original_func(*args, **kwargs)
        plugin_id = ctx.get('plugin_id', 'unknown') if ctx else 'unknown'
        raise PermissionError(f"插件 {plugin_id} 无权调用危险函数: {name}")
    return _inner


def _guarded_getattr(obj, name, *default):
    """守卫版 getattr：拦截插件帧对危险属性的访问，保留默认值语义。

    Args:
        obj: 目标对象。
        name: 被访问的属性名。
        *default: 属性不存在时的默认值。

    Returns:
        属性值或默认值。

    Raises:
        PermissionError: 插件帧访问危险属性名时。
    """
    if not _runtime_guard_active.get():
        return ORIGINAL_GETATTR(obj, name, *default)
    try:
        caller_globals = sys._getframe(1).f_globals
    except ValueError:
        caller_globals = None
    ctx = _plugin_context.get()
    plugin_id = ctx.get('plugin_id', 'unknown') if ctx else 'unknown'
    trusted_host_reflection = bool(
        _trusted_internal_import.get()
        and not _is_plugin_import_caller(caller_globals, plugin_id)
    )
    if (
        ctx is not None
        and not ctx.get('sandbox_disabled', False)
        and _called_from_plugin_frame(caller_globals)
        and not trusted_host_reflection
        and not _is_authorized_dependency_import(ctx, caller_globals)
        and name in BLOCKED_ATTRIBUTE_NAMES
    ):
        raise PermissionError(f"插件 {plugin_id} 无权访问危险属性: {name}")
    return ORIGINAL_GETATTR(obj, name, *default)


def _guarded_globals():
    """守卫版 globals：禁止插件帧获取调用方全局命名空间以防沙箱逃逸。"""
    try:
        caller_globals = sys._getframe(1).f_globals
    except ValueError:
        caller_globals = {}
    ctx = _plugin_context.get()
    if (
        _runtime_guard_active.get()
        and ctx is not None
        and _called_from_plugin_frame(caller_globals)
        and not _is_authorized_dependency_import(ctx, caller_globals)
    ):
        plugin_id = ctx.get('plugin_id', 'unknown')
        if not (
            _trusted_internal_import.get()
            and not _is_plugin_import_caller(caller_globals, plugin_id)
        ):
            raise PermissionError(f"插件 {plugin_id} 无权访问 globals")
    return caller_globals


def _called_from_plugin_frame(caller_globals=None) -> bool:
    """判断调用方帧是否属于当前插件代码（插件模块名或绑定的 callable globals）。"""
    ctx = _plugin_context.get()
    if ctx is None:
        return False
    callable_globals = ctx.get('callable_globals')
    if callable_globals is not None and caller_globals is callable_globals:
        return True
    plugin_id = ctx.get('plugin_id', 'unknown')
    if not isinstance(caller_globals, dict):
        return False
    module_name = caller_globals.get('__name__', '')
    return _is_plugin_import_caller(caller_globals, plugin_id) or module_name.startswith(f'plugin_{plugin_id}')


def guarded_exec(byte_code, globals_dict):
    """使用原始 exec 执行字节码（供沙箱内部受信路径使用）。"""
    return ORIGINAL_EXEC(byte_code, globals_dict)


_INTERNAL_HOST_ROOTS = frozenset({'apps', 'middleware', 'consumers', 'util', 'django', 'Tenon'})


def _is_internal_host_module(fullname: str) -> bool:
    """判断模块名是否属于宿主内部模块树（apps/middleware/consumers/util/django/Tenon）。"""
    parts = fullname.split('.')
    if parts[0] in _INTERNAL_HOST_ROOTS:
        return True
    return len(parts) >= 2 and parts[0] == 'src' and parts[1] in _INTERNAL_HOST_ROOTS


def _assert_module_import_allowed(fullname: str, plugin_id: str, permissions: List[str]):
    """校验插件是否允许导入给定模块，不允许时抛 ImportError。"""
    blocked = get_blocked_modules_for_permissions(permissions)
    if _is_module_blocked(fullname, blocked):
        raise ImportError(f"插件无权导入模块: {fullname}")

    if _is_internal_host_module(fullname):
        if not _plugin_import_guard._is_public_internal_import(fullname, permissions):
            raise ImportError(f"插件无权直接导入: {fullname}")


@contextlib.contextmanager
def trusted_internal_imports():
    """上下文管理器：在作用域内标记内部导入受信，绕过插件导入限制。"""
    token = _trusted_internal_import.set(True)
    try:
        yield
    finally:
        _trusted_internal_import.reset(token)


@contextlib.contextmanager
def host_runtime_context():
    """隔离宿主回调与调用方插件的运行时沙箱上下文。"""
    plugin_token = _plugin_context.set(None)
    guard_token = _runtime_guard_active.set(False)
    third_party_token = _third_party_caller.set(False)
    trusted_token = _trusted_internal_import.set(False)
    try:
        yield
    finally:
        _trusted_internal_import.reset(trusted_token)
        _third_party_caller.reset(third_party_token)
        _runtime_guard_active.reset(guard_token)
        _plugin_context.reset(plugin_token)


def _is_plugin_import_caller(globals_dict, plugin_id: str) -> bool:
    """判断调用方 globals 是否属于插件自身代码帧；非字典 globals 保守视为插件帧。"""
    if not isinstance(globals_dict, dict):
        return True
    module_name = globals_dict.get('__name__', '')
    return (
        module_name == f'plugin_{plugin_id}'
        or module_name == '__main__'
        or module_name.startswith(f'plugins.{plugin_id}.')
    )


def _guarded_import(name, globals=None, locals=None, fromlist=(), level=0):
    """守卫版 __import__：对插件导入执行权限与白名单检查，并标记第三方依赖导入栈。

    Args:
        name: 被导入的模块名。
        globals: 调用方全局命名空间。
        locals: 调用方局部命名空间。
        fromlist: from 导入的符号列表。
        level: 相对导入级别。

    Returns:
        导入的模块对象。

    Raises:
        ImportError: 插件无权导入该模块或符号时。
    """
    if not _runtime_guard_active.get():
        return ORIGINAL_IMPORT(name, globals, locals, fromlist, level)
    ctx = _plugin_context.get()
    if ctx is None or ctx.get('sandbox_disabled', False):
        return ORIGINAL_IMPORT(name, globals, locals, fromlist, level)

    plugin_id = ctx.get('plugin_id', 'unknown')
    permissions = ctx.get('permissions', [])
    plugin_caller = _is_plugin_import_caller(globals, plugin_id)
    if level == 0 and plugin_caller:
        if name == 'src.apps.plugin.base' and not fromlist:
            raise ImportError("插件必须从 apps.plugin.base 显式导入公开符号")
        if name == 'src.apps.plugin' and fromlist and any(item == 'base' for item in fromlist):
            raise ImportError("插件必须从 apps.plugin.base 显式导入公开符号")
        _assert_module_import_allowed(name, plugin_id, permissions)

    token = _third_party_caller.set(not plugin_caller)
    try:
        module = ORIGINAL_IMPORT(name, globals, locals, fromlist, level)
    finally:
        _third_party_caller.reset(token)

    if level == 0 and fromlist and plugin_caller:
        for item in fromlist:
            if item == '*':
                continue
            if name == 'src.apps.plugin.base' and item.startswith('_'):
                raise ImportError(f"插件无权导入私有符号: {name}.{item}")
            child_name = f'{name}.{item}'
            _assert_module_import_allowed(child_name, plugin_id, permissions)
    return module


def _is_path_inside(base_path: str, candidate_path: str) -> bool:
    """判断候选路径解析符号链接后是否位于基础目录内。"""
    token = _policy_path_resolution.set(True)
    try:
        base_real = os.path.realpath(base_path)
        candidate_real = os.path.realpath(candidate_path)
    finally:
        _policy_path_resolution.reset(token)
    try:
        return os.path.commonpath([base_real, candidate_real]) == base_real
    except ValueError:
        return False


def _mode_needs_write(mode: str) -> bool:
    """判断打开模式是否包含写语义。"""
    return any(flag in mode for flag in ('w', 'a', 'x', '+'))


def _mode_needs_read(mode: str) -> bool:
    """判断打开模式是否包含读语义。"""
    return 'r' in mode or '+' in mode or not _mode_needs_write(mode)


def _has_permission(permissions: List[str], permission: str) -> bool:
    """判断权限列表是否包含给定权限（支持通配匹配）。"""
    return permission_matches(permissions, permission)


def _has_any_permission(permissions: List[str], required_permissions) -> bool:
    """判断权限列表是否满足任一所需权限。"""
    return any(_has_permission(permissions, permission) for permission in required_permissions)


def _has_path_permission(permissions: List[str], file_path: str) -> bool:
    """判断 file.path 或 file.path:<目录> 声明是否授权访问目标文件。"""
    if _has_permission(permissions, 'file.path'):
        return True
    for permission in permissions:
        if permission.startswith('file.path:'):
            declared = permission[len('file.path:'):]
            if _is_path_inside(declared, file_path):
                return True
    return False


def _is_trusted_import_library_resource(file_path: str) -> bool:
    """只在加载器受信导入期间允许读取 Python 库自身的数据文件。"""
    if not _trusted_internal_import.get():
        return False
    token = _policy_path_resolution.set(True)
    try:
        resolved = os.path.realpath(file_path)
        library_paths = sysconfig.get_paths()
        roots = [
            library_paths[name]
            for name in ("stdlib", "platstdlib", "purelib", "platlib")
            if library_paths.get(name)
        ]
        context = _plugin_context.get()
        if context and context.get('plugin_dir'):
            from .venv_manager import plugin_venv_manager
            plugin_dir = context['plugin_dir']
            if os.path.basename(os.path.realpath(plugin_dir)) == context['plugin_id']:
                with host_runtime_context():
                    roots.append(plugin_venv_manager.site_packages_dir(plugin_dir))
    finally:
        _policy_path_resolution.reset(token)
    return any(_is_path_inside(root, resolved) for root in roots)


def _path_from_file_descriptor(file_descriptor: int) -> str:
    """把目录 fd 解析为可执行现有路径授权检查的真实路径。"""
    if isinstance(file_descriptor, bool) or not isinstance(file_descriptor, int):
        raise TypeError("file descriptor must be an integer")

    token = _policy_path_resolution.set(True)
    try:
        try:
            target = os.readlink(f'/proc/self/fd/{file_descriptor}')
        except OSError:
            if fcntl is None:
                raise PermissionError("无法验证文件描述符对应的路径")
            try:
                operation = fcntl.F_GETPATH
            except AttributeError as exc:
                raise PermissionError("无法验证文件描述符对应的路径") from exc
            try:
                target = fcntl.fcntl(file_descriptor, operation, b'\0' * 1024)
            except (OSError, ValueError) as exc:
                raise PermissionError("无法验证文件描述符对应的路径") from exc
            target = os.fsdecode(target.split(b'\0', 1)[0])
    finally:
        _policy_path_resolution.reset(token)

    if not os.path.isabs(target) or target.endswith(' (deleted)'):
        raise PermissionError("无法验证文件描述符对应的路径")
    return target


def _resolve_file_access_path(path, *, dir_fd=None) -> str:
    """解析 fd 或 dir_fd 相对路径，仅用于授权判断，不改变原始系统调用。"""
    if isinstance(path, int) and not isinstance(path, bool):
        if dir_fd is not None:
            raise ValueError("文件描述符路径不能同时指定 dir_fd")
        return _path_from_file_descriptor(path)

    file_path = os.fsdecode(os.fspath(path))
    if dir_fd is None or os.path.isabs(file_path):
        return file_path
    return os.path.join(_path_from_file_descriptor(dir_fd), file_path)


def _runtime_data_dir(plugin_id: str) -> str:
    """返回插件数据目录路径（在受控作用域内解析符号链接）。"""
    token = _policy_path_resolution.set(True)
    try:
        return str(check_data_dir(plugin_id))
    finally:
        _policy_path_resolution.reset(token)


def _assert_file_access(plugin_id: str, permissions: List[str], plugin_dir: str,
                        file_path: str, *, read: bool = False, write: bool = False):
    """校验插件对目标文件路径的读/写访问权限。

    执行边界：插件源码目录只读、禁止访问其他插件数据目录、数据目录外访问
    需要显式 file.path 权限声明；受信导入的 Python 库资源只读放行。

    Args:
        plugin_id: 插件标识。
        permissions: 插件已声明的权限列表。
        plugin_dir: 插件源码目录。
        file_path: 目标文件路径。
        read: 是否需要读访问。
        write: 是否需要写访问。

    Raises:
        PermissionError: 路径访问不被允许时。
    """
    inside_data_dir = False
    inside_plugin_dir = False
    data_dir = _runtime_data_dir(plugin_id) if plugin_dir else None
    if plugin_dir:
        inside_plugin_dir = _is_path_inside(plugin_dir, file_path)
        if inside_plugin_dir and (write or _is_path_inside(os.path.join(plugin_dir, 'data'), file_path)):
            raise PermissionError(f"插件 {plugin_id} 不允许访问此源码路径: {file_path}")
    if data_dir:
        inside_data_dir = _is_path_inside(data_dir, file_path)
        if not inside_data_dir and _is_path_inside(str(plugin_data_root()), file_path):
            raise PermissionError("无权访问其他插件的数据")

    if read and not write and _is_trusted_import_library_resource(file_path):
        return

    has_path_permission = _has_path_permission(permissions, file_path)
    if write and has_path_permission and any(
        _is_path_inside(root, file_path) for root in (settings.BUILTIN_PLUGINS_DIR, settings.PLUGINS_DIR)
    ):
        raise PermissionError("插件源码目录只读")
    if not inside_data_dir and not inside_plugin_dir and not has_path_permission:
        raise PermissionError(f"插件 {plugin_id} 无权访问文件: {file_path}")

    if write:
        if not inside_data_dir and not has_path_permission:
            raise PermissionError(f"插件 {plugin_id} 无权写入文件: {file_path}")
        if not has_path_permission and not _has_permission(permissions, 'file.write'):
            raise PermissionError(f"插件 {plugin_id} 无权写入文件: {file_path}")
    if read:
        if inside_plugin_dir and not inside_data_dir and not has_path_permission:
            return
        if not has_path_permission and not _has_permission(permissions, 'file.read'):
            raise PermissionError(f"插件 {plugin_id} 无权读取文件: {file_path}")


def _guarded_open_factory(original_open):
    """构造打开文件前执行文件访问授权的 open 包装器。"""

    def _guarded_open(file, mode='r', *args, **kwargs):
        """open 包装体：按打开模式校验读写权限后调用原始实现。"""
        ctx = _active_runtime_context()
        if ctx is None:
            return original_open(file, mode, *args, **kwargs)

        plugin_id = ctx.get('plugin_id', 'unknown')
        permissions = ctx.get('permissions', [])
        plugin_dir = ctx.get('plugin_dir')

        file_path = _resolve_file_access_path(file)
        _assert_file_access(
            plugin_id,
            permissions,
            plugin_dir,
            file_path,
            read=_mode_needs_read(mode),
            write=_mode_needs_write(mode),
        )
        return original_open(file, mode, *args, **kwargs)

    return _guarded_open


def _guarded_os_open_factory(original_open):
    """构造 os.open 的文件访问授权包装器。"""

    def _guarded_os_open(path, flags, mode=0o777, *args, **kwargs):
        """os.open 包装体：按 flags 解析读写语义并校验文件访问权限。"""
        ctx = _active_runtime_context()
        if ctx is None:
            return original_open(path, flags, mode, *args, **kwargs)
        plugin_id = ctx.get('plugin_id', 'unknown')
        write_flags = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND
        read = not bool(flags & os.O_WRONLY) or bool(flags & os.O_RDWR)
        write = bool(flags & write_flags)
        _assert_file_access(
            plugin_id,
            ctx.get('permissions', []),
            ctx.get('plugin_dir'),
            _resolve_file_access_path(path, dir_fd=kwargs.get('dir_fd')),
            read=read,
            write=write,
        )
        return original_open(path, flags, mode, *args, **kwargs)

    return _guarded_os_open


def _guarded_path_mutation_factory(original_func, operation: str):
    """构造路径变更操作（mkdir/remove/chmod 等）的写权限校验包装器。"""

    def _guarded_path_mutation(path, *args, **kwargs):
        """路径变更包装体：校验写权限；持有 file.read 时允许重建数据目录根。"""
        ctx = _active_runtime_context()
        if ctx is None:
            return original_func(path, *args, **kwargs)
        plugin_id = ctx.get('plugin_id', 'unknown')
        file_path = _resolve_file_access_path(path, dir_fd=kwargs.get('dir_fd'))
        read_allowed_for_data_dir = (
            operation in ('mkdir', 'makedirs')
            and ctx.get('plugin_dir')
            and os.path.abspath(file_path) == _runtime_data_dir(plugin_id)
            and _has_permission(ctx.get('permissions', []), 'file.read')
        )
        try:
            _assert_file_access(
                plugin_id,
                ctx.get('permissions', []),
                ctx.get('plugin_dir'),
                file_path,
                write=True,
            )
        except PermissionError:
            if not read_allowed_for_data_dir:
                raise
        return original_func(path, *args, **kwargs)

    return _guarded_path_mutation


def _guarded_path_read_factory(original_func, operation: str):
    """构造路径 stat 类读取操作（stat/lstat/readlink）的读权限校验包装器。"""

    def _guarded_path_read(path, *args, **kwargs):
        """路径读取包装体：校验读权限；数据目录内 stat 按写权限放宽。"""
        ctx = _active_runtime_context()
        if ctx is None or _policy_path_resolution.get():
            return original_func(path, *args, **kwargs)
        plugin_id = ctx.get('plugin_id', 'unknown')
        permissions = ctx.get('permissions', [])
        plugin_dir = ctx.get('plugin_dir')
        data_dir = _runtime_data_dir(plugin_id) if plugin_dir else None
        file_path = _resolve_file_access_path(path, dir_fd=kwargs.get('dir_fd'))
        if operation in ('stat', 'lstat') and data_dir and os.path.abspath(file_path) == os.path.dirname(data_dir):
            return original_func(path, *args, **kwargs)
        if (
                operation in ('stat', 'lstat')
                and data_dir
                and _is_path_inside(data_dir, file_path)
                and _has_permission(permissions, 'file.write')
        ):
            return original_func(path, *args, **kwargs)

        _assert_file_access(
            plugin_id,
            permissions,
            plugin_dir,
            file_path,
            read=True,
        )
        return original_func(path, *args, **kwargs)

    return _guarded_path_read


def _guarded_listdir_factory(original_func):
    """构造目录列举的读权限校验包装器。"""

    def _guarded_listdir(path=None, *args, **kwargs):
        """os.listdir 包装体：列举前校验目标目录读权限。"""
        ctx = _active_runtime_context()
        if ctx is None:
            return original_func(path, *args, **kwargs)
        target = path if path is not None else '.'
        plugin_id = ctx.get('plugin_id', 'unknown')
        _assert_file_access(
            plugin_id,
            ctx.get('permissions', []),
            ctx.get('plugin_dir'),
            _resolve_file_access_path(target, dir_fd=kwargs.get('dir_fd')),
            read=True,
        )
        return original_func(path, *args, **kwargs) if path is not None else original_func(*args, **kwargs)

    return _guarded_listdir


def _guarded_scandir_factory(original_func):
    """构造 os.scandir 的读权限校验包装器。"""

    def _guarded_scandir(path=None, *args, **kwargs):
        """os.scandir 包装体：扫描前校验目标目录读权限。"""
        ctx = _active_runtime_context()
        if ctx is None:
            return original_func(path, *args, **kwargs)

        target = path if path is not None else '.'
        plugin_id = ctx.get('plugin_id', 'unknown')
        _assert_file_access(
            plugin_id,
            ctx.get('permissions', []),
            ctx.get('plugin_dir'),
            _resolve_file_access_path(target),
            read=True,
        )
        return original_func(path, *args, **kwargs) if path is not None else original_func(*args, **kwargs)

    return _guarded_scandir


def _guarded_asyncio_background_factory(original_func, operation: str):
    """构造后台异步任务创建（create_task 等）的 runtime.async 权限校验包装器。"""

    def _guarded_asyncio_background(*args, **kwargs):
        """后台异步任务包装体：缺少 runtime.async 权限时抛 PermissionError。"""
        ctx = _active_runtime_context()
        if ctx is not None:
            permissions = ctx.get('permissions', [])
            if 'runtime.async' not in permissions:
                plugin_id = ctx.get('plugin_id', 'unknown')
                raise PermissionError(f"插件 {plugin_id} 无权创建后台异步任务: asyncio.{operation}")
        return original_func(*args, **kwargs)

    return _guarded_asyncio_background


def _guarded_two_path_mutation_factory(original_func, operation: str):
    """构造双路径变更操作（rename/replace）的双端写权限校验包装器。"""

    def _guarded_two_path_mutation(src, dst, *args, **kwargs):
        """双路径操作包装体：对源与目标路径分别校验写权限后执行。"""
        ctx = _active_runtime_context()
        if ctx is None:
            return original_func(src, dst, *args, **kwargs)
        plugin_id = ctx.get('plugin_id', 'unknown')
        permissions = ctx.get('permissions', [])
        plugin_dir = ctx.get('plugin_dir')
        src_path = _resolve_file_access_path(src, dir_fd=kwargs.get('src_dir_fd'))
        dst_path = _resolve_file_access_path(dst, dir_fd=kwargs.get('dst_dir_fd'))
        _assert_file_access(plugin_id, permissions, plugin_dir, src_path, write=True)
        _assert_file_access(plugin_id, permissions, plugin_dir, dst_path, write=True)
        return original_func(src, dst, *args, **kwargs)

    return _guarded_two_path_mutation


def _guarded_thread_start_factory(original_start):
    """构造线程启动包装器：新线程内继承调用方上下文，保证插件守卫随线程生效。"""

    def _guarded_thread_start(self, *args, **kwargs):
        """Thread.start 包装体：插件上下文内启动时，用上下文副本包装目标函数。"""
        if _active_runtime_context() is not None:
            ctx = copy_context()
            try:
                original_target = self._target
            except AttributeError:
                original_target = None
            if original_target is not None:
                def _target_with_context(*target_args, **target_kwargs):
                    """在复制的上下文中执行原始目标函数。"""
                    return ctx.run(original_target, *target_args, **target_kwargs)

                self._target = _target_with_context
        return original_start(self, *args, **kwargs)

    return _guarded_thread_start


class _RuntimeGuardEnvironment(MutableMapping):
    """进程级环境代理；仅在插件执行上下文中隐藏并拒绝修改宿主环境。"""

    def __init__(self, delegate):
        """持有被代理的真实环境映射。"""
        self._delegate = delegate

    @staticmethod
    def _blocked() -> bool:
        """判断当前执行上下文是否处于插件内（环境需隐藏并拒绝修改）。"""
        return _active_runtime_context() is not None

    def __getitem__(self, key):
        """读取环境变量；插件上下文内抛出 KeyError（环境对插件隐藏）。"""
        if self._blocked():
            raise KeyError(key)
        return self._delegate[key]

    @staticmethod
    def _authorized_dependency_caller(caller_globals) -> bool:
        """调用方 globals 是否属于授权第三方依赖的代码执行栈。

        ``caller_globals`` 必须由 ``__setitem__`` / ``__delitem__`` 通过
        ``sys._getframe(1)`` 提取后传入——那是真正执行
        ``os.environ[k] = v`` 的代码帧（如 numpy 模块体导入时写
        OPENBLAS_MAIN_FREE）。沙箱自身帧（双重包装时的内层代理）不视为
        第三方栈。与 ``_guarded_getattr`` 等既有豁免同口径：第三方模块帧
        信任，插件自身代码帧（plugins.*）拒绝。
        """
        ctx = _active_runtime_context()
        if ctx is None:
            return False
        if isinstance(caller_globals, dict) and caller_globals is globals():
            return False
        return _is_authorized_dependency_import(ctx, caller_globals)

    def __setitem__(self, key, value):
        """写入环境变量；插件帧拒绝，仅授权第三方依赖栈放行。"""
        if self._blocked():
            try:
                caller_globals = sys._getframe(1).f_globals
            except ValueError:
                caller_globals = None
            if self._authorized_dependency_caller(caller_globals):
                self._delegate[key] = value
                return
            plugin_id = (_plugin_context.get() or {}).get('plugin_id', 'unknown')
            raise PermissionError(f"插件 {plugin_id} 无权修改环境变量")
        self._delegate[key] = value

    def __delitem__(self, key):
        """删除环境变量；插件帧拒绝，仅授权第三方依赖栈放行。"""
        if self._blocked():
            try:
                caller_globals = sys._getframe(1).f_globals
            except ValueError:
                caller_globals = None
            if self._authorized_dependency_caller(caller_globals):
                del self._delegate[key]
                return
            plugin_id = (_plugin_context.get() or {}).get('plugin_id', 'unknown')
            raise PermissionError(f"插件 {plugin_id} 无权修改环境变量")
        del self._delegate[key]

    def __iter__(self):
        """迭代环境变量键；插件上下文内返回空迭代器。"""
        if self._blocked():
            return iter(())
        return iter(self._delegate)

    def __len__(self):
        """返回环境变量数量；插件上下文内返回 0。"""
        if self._blocked():
            return 0
        return len(self._delegate)

    def __repr__(self):
        """返回环境映射表示；插件上下文内返回空映射表示。"""
        if self._blocked():
            return '{}'
        return repr(self._delegate)

    def copy(self):
        """匹配 os._Environ.copy 语义，同时保留运行期环境隐藏。"""
        if self._blocked():
            return {}
        return self._delegate.copy()


def _install_runtime_guard_patches() -> None:
    """进程级幂等安装守卫，避免并发插件调用产生嵌套包装与乱序恢复。"""
    global _runtime_guard_patches_installed
    if _runtime_guard_patches_installed:
        return
    with _runtime_guard_patch_lock:
        if _runtime_guard_patches_installed:
            return

    builtins.eval = _blocked_runtime_call_factory(builtins.eval, 'eval')
    builtins.breakpoint = _blocked_runtime_call_factory(builtins.breakpoint, 'breakpoint')
    builtins.__import__ = _guarded_import
    builtins.getattr = _guarded_getattr
    builtins.globals = _guarded_globals
    builtins.open = _guarded_open_factory(builtins.open)
    io.open = _guarded_open_factory(io.open)
    os.open = _guarded_os_open_factory(os.open)
    os.stat = _guarded_path_read_factory(os.stat, 'stat')
    os.lstat = _guarded_path_read_factory(os.lstat, 'lstat')
    os.readlink = _guarded_path_read_factory(os.readlink, 'readlink')
    os.listdir = _guarded_listdir_factory(os.listdir)
    os.scandir = _guarded_scandir_factory(os.scandir)
    os.mkdir = _guarded_path_mutation_factory(os.mkdir, 'mkdir')
    os.makedirs = _guarded_path_mutation_factory(os.makedirs, 'makedirs')
    os.remove = _guarded_path_mutation_factory(os.remove, 'remove')
    os.rmdir = _guarded_path_mutation_factory(os.rmdir, 'rmdir')
    os.removedirs = _guarded_path_mutation_factory(os.removedirs, 'removedirs')
    os.unlink = _guarded_path_mutation_factory(os.unlink, 'unlink')
    os.chmod = _guarded_path_mutation_factory(os.chmod, 'chmod')
    os.chown = _guarded_path_mutation_factory(os.chown, 'chown')
    os.rename = _guarded_two_path_mutation_factory(os.rename, 'rename')
    os.replace = _guarded_two_path_mutation_factory(os.replace, 'replace')
    threading.Thread.start = _guarded_thread_start_factory(threading.Thread.start)
    os.getenv = _blocked_runtime_call_factory(os.getenv, 'os.getenv')
    os.putenv = _blocked_runtime_call_factory(os.putenv, 'os.putenv')
    os.unsetenv = _blocked_runtime_call_factory(os.unsetenv, 'os.unsetenv')
    os.environ = _RuntimeGuardEnvironment(os.environ)
    asyncio.create_task = _guarded_asyncio_background_factory(asyncio.create_task, 'create_task')
    asyncio.ensure_future = _guarded_asyncio_background_factory(asyncio.ensure_future, 'ensure_future')
    asyncio.to_thread = _guarded_asyncio_background_factory(asyncio.to_thread, 'to_thread')
    os.system = _blocked_runtime_call_factory(os.system, 'os.system')
    os.popen = _blocked_runtime_call_factory(os.popen, 'os.popen')
    os.execv = _blocked_runtime_call_factory(os.execv, 'os.execv')
    os.execve = _blocked_runtime_call_factory(os.execve, 'os.execve')
    os.spawnv = _blocked_runtime_call_factory(os.spawnv, 'os.spawnv')
    os.spawnve = _blocked_runtime_call_factory(os.spawnve, 'os.spawnve')
    os.fork = _blocked_runtime_call_factory(os.fork, 'os.fork')
    os.forkpty = _blocked_runtime_call_factory(os.forkpty, 'os.forkpty')
    os.wait = _blocked_runtime_call_factory(os.wait, 'os.wait')
    os.waitpid = _blocked_runtime_call_factory(os.waitpid, 'os.waitpid')
    os.wait3 = _blocked_runtime_call_factory(os.wait3, 'os.wait3')
    os.wait4 = _blocked_runtime_call_factory(os.wait4, 'os.wait4')
    os.kill = _blocked_runtime_call_factory(os.kill, 'os.kill')
    os.killpg = _blocked_runtime_call_factory(os.killpg, 'os.killpg')
    os.nice = _blocked_runtime_call_factory(os.nice, 'os.nice')
    os.setuid = _blocked_runtime_call_factory(os.setuid, 'os.setuid')
    os.setgid = _blocked_runtime_call_factory(os.setgid, 'os.setgid')
    os.setreuid = _blocked_runtime_call_factory(os.setreuid, 'os.setreuid')
    os.setregid = _blocked_runtime_call_factory(os.setregid, 'os.setregid')
    os.setsid = _blocked_runtime_call_factory(os.setsid, 'os.setsid')
    os.setpgid = _blocked_runtime_call_factory(os.setpgid, 'os.setpgid')
    os.setpgrp = _blocked_runtime_call_factory(os.setpgrp, 'os.setpgrp')
    _runtime_guard_patches_installed = True


@contextlib.contextmanager
def runtime_guard():
    """上下文管理器：安装进程级运行期守卫补丁并在作用域内激活守卫检查。"""
    _install_runtime_guard_patches()
    token = _runtime_guard_active.set(True)
    try:
        yield
    finally:
        _runtime_guard_active.reset(token)


ALLOWED_DUNDER_METHODS = {
    '__enter__', '__exit__',
    '__iter__', '__next__',
    '__len__', '__getitem__', '__setitem__', '__delitem__',
    '__contains__', '__call__',
    '__str__', '__repr__',
    '__bool__', '__hash__',
    '__eq__', '__ne__', '__lt__', '__le__', '__gt__', '__ge__',
    '__add__', '__sub__', '__mul__', '__truediv__', '__floordiv__', '__mod__',
    '__neg__', '__pos__', '__abs__',
    '__init__', '__new__',
    '__format__',
}

BLOCKED_ATTRIBUTE_NAMES = {
    '__class__', '__bases__', '__mro__', '__subclasses__',
    '__globals__', '__code__', '__closure__', '__func__',
    '__self__', '__module__', '__dict__', '__defaults__',
    '__kwdefaults__', '__getattribute__',
    '__getattr__', '__setattr__', '__delattr__',
    'gi_frame', 'gi_code', 'cr_frame', 'cr_code', 'tb_frame',
    'f_globals', 'f_locals', 'func_globals',
    'modules', 'path_hooks', 'meta_path',
}


def plugin_guarded_attribute(obj, name):
    """RestrictedPython 属性访问守卫：拒绝危险与私有属性名，仅接受映射载荷。"""
    if name in BLOCKED_ATTRIBUTE_NAMES:
        raise AttributeError(
            f'"_attribute_" not allowed to access dangerous name "{name}"'
        )
    if name.startswith('_') and name not in ALLOWED_DUNDER_METHODS:
        raise AttributeError(
            f'"_attribute_" not allowed to access private name "{name}"'
        )
    if isinstance(obj, dict):
        return obj[name]
    raise AttributeError("RestrictedPython 属性代理只接受映射载荷")


def build_restricted_globals(plugin_id: str) -> Dict:
    """构建 RestrictedPython 执行用全局字典。

    移除 exec/eval/compile/__import__/breakpoint 等危险内建，注入属性访问、
    下标、迭代与打印收集守卫，并写入插件模块名。

    Args:
        plugin_id: 插件标识，用于生成执行模块名。

    Returns:
        插件代码编译执行时使用的全局字典。
    """
    globals_dict = safe_globals.copy()

    globals_dict['__builtins__'] = {
        k: v for k, v in safe_globals.get('__builtins__', {}).items()
        if k not in ('exec', 'eval', 'compile', '__import__', 'breakpoint')
    }

    globals_dict['_getattr_'] = plugin_guarded_attribute
    globals_dict['_getitem_'] = default_guarded_getitem
    globals_dict['_getiter_'] = default_guarded_getiter
    globals_dict['_iter_unpack_sequence_'] = guarded_iter_unpack_sequence
    globals_dict['_unpack_sequence_'] = guarded_unpack_sequence
    globals_dict['_print_'] = PrintCollector
    globals_dict['__metaclass__'] = type
    globals_dict['__name__'] = f'plugin_{plugin_id}'
    globals_dict['_plugin_id'] = plugin_id

    return globals_dict


class ASTValidator:
    """插件源码静态 AST 扫描器：检测禁止导入、危险属性与受限反射调用。"""

    BLOCKED_ATTRIBUTE_NAMES = BLOCKED_ATTRIBUTE_NAMES
    BLOCKED_REFLECTION_FUNCTIONS = {
        'setattr', 'delattr',
        'vars', 'dir', 'globals', 'locals', '__import__',
    }

    @staticmethod
    def validate(source_code: str, filepath: str = '', blocked_modules: Optional[Set[str]] = None,
                 *, sink_strings: Optional[List[str]] = None) -> List[str]:
        """静态扫描插件源码并返回违规告警列表。

        Args:
            source_code: 插件源码文本。
            filepath: 文件路径，用于告警定位。
            blocked_modules: 被禁模块集合；缺省为基础与网络被禁集合。
            sink_strings: 可选输出参数，收集进入 exec/eval/compile 等动态执行汇点的字符串。

        Returns:
            告警字符串列表；空列表表示扫描通过。
        """
        if blocked_modules is None:
            blocked_modules = BLOCKED_MODULES_BASE | BLOCKED_MODULES_NETWORK
        warnings = []
        try:
            tree = ast.parse(source_code)
        except SyntaxError as e:
            return [f"{filepath}: 语法错误: {e}"]

        os_module_aliases = {'os'}
        blocked_os_function_aliases = set()
        checks = []
        dynamic_nodes = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.Import, ast.ImportFrom, ast.Attribute, ast.Call)):
                checks.append(node)
            if isinstance(node, ast.Assign) or (
                isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and node.func.id in _DYNAMIC_EXEC_SINK_NAMES
            ):
                dynamic_nodes.append(node)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == 'os':
                        os_module_aliases.add(alias.asname or alias.name)
            if isinstance(node, ast.ImportFrom) and node.module == 'os':
                for alias in node.names:
                    if alias.name in BLOCKED_OS_FUNCTIONS:
                        blocked_os_function_aliases.add(alias.asname or alias.name)

        if sink_strings is not None:
            sink_strings.extend(_dynamic_strings_from_nodes(dynamic_nodes))
        for node in checks:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if _is_module_blocked(alias.name, blocked_modules):
                        warnings.append(f"{filepath}: 导入被禁止的模块: {alias.name}")

            if isinstance(node, ast.ImportFrom):
                if node.module:
                    if _is_module_blocked(node.module, blocked_modules):
                        warnings.append(f"{filepath}: 从被禁止的模块导入: {node.module}")
                    if node.module == 'os' and any(alias.name == 'environ' for alias in node.names):
                        warnings.append(f"{filepath}: 从 os 导入被禁止的环境映射: environ")

            if isinstance(node, ast.Attribute):
                if node.attr in ASTValidator.BLOCKED_ATTRIBUTE_NAMES:
                    warnings.append(f"{filepath}: 访问被禁止的属性: {node.attr}")
                # ``os.environ`` / ``environ`` 读取同属进程环境访问：运行期由
                # _RuntimeGuardEnvironment 拦截，静态扫描必须一并拒绝。
                if node.attr == 'environ':
                    warnings.append(f"{filepath}: 访问被禁止的属性: {node.attr}")

            if isinstance(node, ast.Call):
                func = node.func
                if isinstance(func, ast.Attribute):
                    if (
                        isinstance(func.value, ast.Name)
                        and func.value.id in os_module_aliases
                        and func.attr in BLOCKED_OS_FUNCTIONS
                    ):
                        warnings.append(f"{filepath}: 发现受限 os 函数调用: {func.attr}")
                if isinstance(func, ast.Name) and func.id in blocked_os_function_aliases:
                    warnings.append(f"{filepath}: 发现受限 os 函数调用: {func.id}")
                if isinstance(func, ast.Name) and func.id in {'getattr', 'hasattr'}:
                    attribute_name = (
                        node.args[1].value
                        if len(node.args) >= 2
                        and isinstance(node.args[1], ast.Constant)
                        and isinstance(node.args[1].value, str)
                        else None
                    )
                    if (
                        attribute_name is None
                        or attribute_name.startswith('_')
                        or attribute_name in ASTValidator.BLOCKED_ATTRIBUTE_NAMES
                    ):
                        warnings.append(f"{filepath}: 发现受限反射函数调用: {func.id}")
                elif isinstance(func, ast.Name) and func.id in ASTValidator.BLOCKED_REFLECTION_FUNCTIONS:
                    warnings.append(f"{filepath}: 发现受限反射函数调用: {func.id}")

        return warnings

# 兜底正则只针对真正进入动态执行汇点（exec / eval / compile）的字符串。
# 插件后端经常内嵌要下发到节点容器执行的脚本（如 Docker 网络探测、容器内
# 工具脚本），这些字符串里的 import 语句不会在 Panel 进程内执行，按原文
# 扫描会把合法的内嵌脚本误判为沙箱违规并阻断插件加载。真正在进程内执行
# 的动态字符串仍由本扫描兜底，运行期则由 import guard 强制拦截。
_DYNAMIC_EXEC_SINK_NAMES = frozenset({'exec', 'eval', 'compile'})


def _fold_constant_string(node: ast.AST) -> Optional[str]:
    """折叠常量字符串表达式（字面量、全常量 f-string、常量拼接）。

    返回 None 表示无法静态确定字符串内容（含变量插值、非字符串常量）。
    """
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.FormattedValue):
        # 带格式转换（!r/!s/!a）或格式说明（:>10）时，折叠结果不等于实际执行时
        # 的字符串（例如 f"{'import socket'!r}" 执行的是带引号的字面量展示），
        # 无法静态定值，交由运行期 import guard 拦截。
        if node.conversion != -1 or node.format_spec is not None:
            return None
        # f-string 占位符内若为纯常量表达式（如 {"sock" + "et"}），可静态折叠；
        # 含变量等不可定值表达式返回 None，交由运行期 import guard 拦截。
        return _fold_constant_string(node.value)
    if isinstance(node, ast.JoinedStr):
        parts = [_fold_constant_string(value) for value in node.values]
        if parts and all(part is not None for part in parts):
            return ''.join(parts)
        return None
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _fold_constant_string(node.left)
        right = _fold_constant_string(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _collect_dynamic_execution_strings(source_code: str) -> List[str]:
    """收集源码中进入 exec / eval / compile 汇点的字符串常量。

    覆盖三类形态：字面量直接作为汇点实参、经变量绑定后传入汇点、常量
    拼接（含全常量 f-string）后传入汇点。跨函数传递、参数化等间接形态
    无法静态追踪，交由运行期 import guard 强制拦截；解析失败（含语法
    错误、非法输入）返回空列表，语法错误由 ASTValidator 单独报告。
    """
    try:
        tree = ast.parse(source_code)
    except Exception:
        return []

    return _dynamic_strings_from_nodes(ast.walk(tree))


def _dynamic_strings_from_nodes(nodes) -> List[str]:
    """从 AST 节点中提取进入 exec/eval/compile 等动态执行汇点的字符串。

    覆盖两类形态：直接作为汇点实参的常量（含全常量 f-string 与常量拼接），
    以及经常量赋值绑定后传入汇点的变量实参。

    Args:
        nodes: AST 节点可迭代对象。

    Returns:
        可静态确定的动态执行字符串列表。
    """
    sink_strings: List[str] = []
    sink_names: Set[str] = set()
    bound_strings: Dict[str, str] = {}
    for node in nodes:
        if isinstance(node, ast.Assign):
            folded = _fold_constant_string(node.value)
            if folded is not None:
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        bound_strings[target.id] = folded
        elif isinstance(node, ast.Call):
            func = node.func
            if not (isinstance(func, ast.Name) and func.id in _DYNAMIC_EXEC_SINK_NAMES):
                continue
            # 首个实参既可能是位置参数，也可能是关键字形式。内置汇点里只有
            # compile 接受 source= 关键字（exec/eval 在 3.11/3.13 均拒绝关键字，
            # 传 TypeError），因此只认 source，避免把自定义 def compile(string)
            # 的调用误判为汇点。
            first_arg: Optional[ast.AST] = node.args[0] if node.args else None
            if first_arg is None:
                for keyword in node.keywords:
                    if keyword.arg == 'source':
                        first_arg = keyword.value
                        break
            if first_arg is None:
                continue
            folded = _fold_constant_string(first_arg)
            if folded is not None:
                sink_strings.append(folded)
            elif isinstance(first_arg, ast.Name):
                sink_names.add(first_arg.id)

    for name in sink_names:
        folded = bound_strings.get(name)
        if folded is not None:
            sink_strings.append(folded)
    return sink_strings


def _callable_diagnostic_name(func):
    """提取可调用对象的名称用于诊断；无法提取时返回空串。"""
    try:
        return func.__name__
    except AttributeError:
        return ""


class PluginSandbox:
    """插件沙箱执行器：单例，提供受限执行、超时、并发背压与错误归一化。

    职责：

    - 插件代码静态扫描与受限编译（validate_plugin_code / compile_restricted_code）；
    - 同步与异步执行入口，执行期间启用导入守卫与运行期守卫（execute_safe / execute_safe_async）；
    - 有界并发槽位与排队超时背压，容量耗尽转化为可重试错误。
    """

    _scan_lock = threading.Lock()
    _clean_scans = OrderedDict()
    _scan_capacity = 4096
    _instance = None
    _instance_lock = threading.Lock()
    #: 同步执行器工作线程数（与模块常量保持一致，供测试与容量评估引用）。
    _SYNC_EXECUTOR_MAX_WORKERS = PLUGIN_SYNC_WORKERS

    def __new__(cls):
        """创建或返回沙箱单例，初始化同步执行器与并发槽位。"""
        if cls._instance is None:
            with cls._instance_lock:
                if cls._instance is None:
                    instance = super().__new__(cls)
                    instance._executor_lock = threading.Lock()
                    instance._nested_executors = {}
                    instance._nested_slots = {
                        depth: threading.BoundedSemaphore(PLUGIN_SYNC_WORKERS)
                        for depth in (1, 2, 3)
                    }
                    instance._execution_timeouts: Dict[str, int] = {}
                    instance._default_timeout = 30
                    instance._sync_executor = ThreadPoolExecutor(
                        max_workers=PLUGIN_SYNC_WORKERS,
                        thread_name_prefix="plugin-sandbox",
                    )
                    # 并发槽位同时承担背压职责：排队请求最多等待
                    # PLUGIN_SYNC_QUEUE_TIMEOUT_SECONDS，超时才判定容量耗尽。
                    instance._sync_execution_slots = threading.BoundedSemaphore(
                        PLUGIN_SYNC_WORKERS + PLUGIN_SYNC_QUEUE_DEPTH
                    )
                    cls._instance = instance
        return cls._instance

    def _ensure_sync_executor(self) -> ThreadPoolExecutor:
        """返回可用的同步执行器；被外部关闭后自动重建。

        长生命周期持有者（模块级单例、已注入的引用）在执行器被 ``reset()``
        或外部代码 shutdown 之后仍应能继续提交任务，而不是永久抛
        ``cannot schedule new futures after shutdown``。

        Returns:
            处于可用状态的线程池。
        """
        with self._executor_lock:
            executor = self._sync_executor
            is_shutdown = False
            if executor is not None:
                try:
                    is_shutdown = bool(executor._shutdown)
                except AttributeError:
                    is_shutdown = False
            if executor is not None and not is_shutdown:
                return executor
            self._sync_executor = ThreadPoolExecutor(
                max_workers=self._SYNC_EXECUTOR_MAX_WORKERS,
                thread_name_prefix="plugin-sandbox",
            )
            return self._sync_executor

    def _execution_pool(self, depth, dedicated):
        if not depth and not dedicated:
            return self._ensure_sync_executor()
        with self._executor_lock:
            pool = self._nested_executors.get(depth)
            if pool is None:
                pool = ThreadPoolExecutor(
                    max_workers=4 if depth else 2,
                    thread_name_prefix=f"plugin-sandbox-{depth}",
                )
                self._nested_executors[depth] = pool
            return pool

    def _shutdown_sync_executor(self) -> None:
        """关闭当前同步执行器并置空，后续由 ``_ensure_sync_executor`` 惰性重建。"""
        with self._executor_lock:
            for pool in self._nested_executors.values():
                pool.shutdown(wait=False, cancel_futures=True)
            self._nested_executors.clear()
            executor = self._sync_executor
            if executor is None:
                return
            try:
                executor.shutdown(wait=False, cancel_futures=True)
            except TypeError:  # pragma: no cover - Python < 3.9
                executor.shutdown(wait=False)
            self._sync_executor = None

    @classmethod
    def reset(cls):
        """重置沙箱运行态：保留单例与并发槽位，只替换同步执行器。

        保留实例是必要的：模块级 ``plugin_manager`` 等长生命周期持有者不会
        重新取单例。保留信号量同样必要：在途任务仍占用并发额度，若 reset
        重建满额信号量，新旧线程池会同时超出并发上限运行。
        """
        uninstall_import_guard()
        with cls._instance_lock:
            instance = cls._instance
        if instance is not None:
            instance._shutdown_sync_executor()
            # 立即重建，保证持旧引用的调用方在 reset 后可直接提交任务。
            instance._ensure_sync_executor()

    def activate(self):
        """激活沙箱：安装插件导入守卫。"""
        install_import_guard()

    def deactivate(self):
        """停用沙箱：移除插件导入守卫。"""
        uninstall_import_guard()

    def validate_plugin_code(self, plugin_dir: str, permissions: Optional[List[str]] = None) -> List[str]:
        """静态扫描插件 backend 目录的全部 Python 文件并返回违规列表。

        以文件路径、内容摘要与被禁模块集合为键缓存干净扫描结果，避免重复扫描。

        Args:
            plugin_dir: 插件安装目录。
            permissions: 插件已声明权限列表，用于计算被禁模块集合。

        Returns:
            告警字符串列表；空列表表示扫描通过。
        """
        warnings = []
        backend_dir = os.path.join(plugin_dir, 'backend')
        if not os.path.isdir(backend_dir):
            return warnings

        blocked = get_blocked_modules_for_permissions(permissions or [])

        def report_walk_error(error: OSError) -> None:
            """把目录遍历失败记录为告警。"""
            warnings.append(f"{error.filename}: 无法扫描插件目录: {error.strerror}")

        for root, dirs, files in os.walk(backend_dir, onerror=report_walk_error):
            for f in files:
                if not f.endswith('.py'):
                    continue
                filepath = os.path.join(root, f)
                try:
                    with open(filepath, 'r', encoding='utf-8') as fh:
                        content = fh.read()

                    digest = hashlib.sha256(content.encode('utf-8')).digest()
                    key = (filepath, digest, blocked)
                    with self._scan_lock:
                        if key in self._clean_scans:
                            self._clean_scans.move_to_end(key)
                            continue
                    sink_strings = []
                    ast_warnings = ASTValidator.validate(content, filepath, blocked, sink_strings=sink_strings)
                    warnings.extend(ast_warnings)

                    # Word-boundary aware substring scan: the AST validator
                    # above is authoritative; this is a backstop to catch
                    # `import <blocked>` / `from <blocked>` nested in strings
                    # that actually reach exec/eval/compile. Match the module
                    # name as a whole token so `import wheel` does NOT match
                    # `import wheelhouse`. Strings that are only shipped
                    # elsewhere (e.g. container scripts dispatched to nodes)
                    # never execute inside the panel process and must not be
                    # flagged — see _collect_dynamic_execution_strings.
                    if not sink_strings:
                        if not ast_warnings:
                            with self._scan_lock:
                                self._clean_scans[key] = None
                                if len(self._clean_scans) > self._scan_capacity:
                                    self._clean_scans.popitem(last=False)
                        continue
                    # AST 层已就同一文件同一模块报过告警时不再重复。按 AST 层
                    # 的两种确切文案做全等比较——子串匹配会被 socket 与
                    # socketserver 这类「模块名互为子串」的组合误抑制。
                    existing_ast_warnings = set(ast_warnings)
                    for blocked_mod in blocked:
                        pattern = re.compile(
                            r'(?<![\w.])import\s+' + re.escape(blocked_mod) + r'(?![\w.])'
                            r'|(?<![\w.])from\s+' + re.escape(blocked_mod) + r'(?![\w.])'
                        )
                        if any(pattern.search(s) for s in sink_strings):
                            duplicate = (
                                f"{filepath}: 导入被禁止的模块: {blocked_mod}" in existing_ast_warnings
                                or f"{filepath}: 从被禁止的模块导入: {blocked_mod}" in existing_ast_warnings
                            )
                            if not duplicate:
                                warnings.append(f"{filepath}: 发现被禁止的模块导入: {blocked_mod}")

                except Exception as exc:
                    warnings.append(f"{filepath}: 无法完成插件沙箱扫描: {type(exc).__name__}")

        return warnings

    def compile_restricted_code(self, source_code: str, filename: str = '<plugin>'):
        """使用 RestrictedPython 编译插件源码；不可用或编译失败时回退标准编译。"""
        if RESTRICTED_PYTHON_AVAILABLE:
            try:
                byte_code = compile_restricted(source_code, filename, 'exec')
                return byte_code
            except Exception as e:
                Log.debug(f"[PluginSandbox] RestrictedPython 编译失败，使用标准编译: {e}")

        return compile(source_code, filename, 'exec')

    def execute_safe(self, plugin_id: str, func: Callable, *args, permissions: Optional[List[str]] = None,
                     plugin_dir: str = None, sandbox_disabled: bool = False, timeout: int | None = None,
                     **kwargs) -> Any:
        """在沙箱保护下同步执行插件函数并返回结果。"""
        return self._execute_safe_impl(plugin_id, func, args, kwargs, permissions, plugin_dir,
                                       sandbox_disabled, timeout, None)

    def _execute_dedicated_route(self, plugin_id, execution_grant, func, args, kwargs, permissions, plugin_dir):
        """经专用路由（如日志导出）执行插件函数：校验执行许可并使用独立并发槽位与超时。"""
        with trusted_internal_imports():
            from src.apps.plugin.core.route_execution_policy import require_current_route_execution_grant
        require_current_route_execution_grant(plugin_id, execution_grant)
        return self._execute_safe_impl(plugin_id, func, args, kwargs, permissions, plugin_dir,
                                       False, _JOB_LOG_EXPORT_SANDBOX_TIMEOUT, _JOB_LOG_EXPORT_SLOTS)

    def _execute_safe_impl(self, plugin_id, func, args, kwargs, permissions, plugin_dir,
                           sandbox_disabled, timeout, route_slots):
        """提交插件函数到同步执行器并按超时等待结果，超时与异常归一化为插件执行错误。

        Args:
            plugin_id: 插件标识。
            func: 待执行的插件函数。
            args: 位置参数。
            kwargs: 关键字参数。
            permissions: 插件已声明权限列表。
            plugin_dir: 插件源码目录。
            sandbox_disabled: 是否关闭沙箱。
            timeout: 执行超时秒数；None 表示按插件级或默认值解析。
            route_slots: 专用路由并发槽位（可选）。

        Returns:
            插件函数的返回值。

        Raises:
            PluginExecutionError: 执行超时或出错时。
        """
        timeout = self._resolve_timeout(plugin_id, timeout)
        deadline = monotonic() + timeout
        if _sync_deadline.get() is not None:
            deadline = min(deadline, _sync_deadline.get())
        budget = max(0.0, deadline - monotonic())
        future = self._submit_sync(plugin_id, func, args, kwargs, permissions, plugin_dir,
                                   sandbox_disabled, route_slots, min(PLUGIN_SYNC_QUEUE_TIMEOUT_SECONDS, budget),
                                   deadline=deadline)
        try:
            return future.result(timeout=max(0.0, deadline - monotonic()))
        except FutureTimeoutError as error:
            # Python 线程不能安全地强制终止。槽位直到任务真实退出才释放，
            # 因此卡死插件最多占满有界执行器，而不会无限占用请求线程或创建线程。
            cancelled = future.cancel()
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

            dump_id = capture_plugin_error_dump(
                plugin_id,
                error,
                context=PluginDumpContext(phase="plugin.sandbox.timeout", callable_name=_callable_diagnostic_name(func), extra={"timeout_seconds": timeout}),
            ) or ""
            Log.bind(plugin_id=plugin_id).error(f"[PluginSandbox] 插件 {plugin_id} 执行超时 ({timeout}s)")
            error_class = PluginExecutionError if cancelled else PluginExecutionUnconfirmed
            raise error_class(
                plugin_id,
                f"执行超时 ({timeout}s)",
                "TimeoutError",
                dump_id=dump_id,
            ) from error
        except PluginExecutionError:
            raise
        except Exception as error:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

            dump_id = capture_plugin_error_dump(
                plugin_id,
                error,
                context=PluginDumpContext(phase="plugin.sandbox", callable_name=_callable_diagnostic_name(func)),
            ) or ""
            message, trace, sensitive = _safe_execution_failure(error)
            Log.bind(plugin_id=plugin_id).error(f"[PluginSandbox] 插件 {plugin_id} 执行出错: {message}{trace}")
            retryable, retry_after = _plugin_retry_metadata(error)
            raise PluginExecutionError(
                plugin_id,
                message,
                type(error).__name__,
                retryable=retryable,
                retry_after=retry_after,
                outcome_unconfirmed=_plugin_outcome_unconfirmed(error),
                dump_id=dump_id,
            ) from (None if sensitive else error)

    def _submit_sync(self, plugin_id, func, args, kwargs, permissions, plugin_dir,
                     sandbox_disabled, route_slots, queue_timeout, *, deadline=None):
        """提交插件函数到同步执行器，带并发槽位与排队超时背压。

        Args:
            plugin_id: 插件标识。
            func: 待执行的插件函数。
            args: 位置参数。
            kwargs: 关键字参数。
            permissions: 插件已声明权限列表。
            plugin_dir: 插件源码目录。
            sandbox_disabled: 是否关闭沙箱。
            route_slots: 专用路由并发槽位（可选）。
            queue_timeout: 排队等待槽位的最大秒数。

        Returns:
            已提交任务的 Future。

        Raises:
            PluginExecutionError: 并发槽位或专用路由槽位耗尽时。
        """
        depth = _sync_depth.get()
        if depth and depth not in self._nested_slots:
            raise PluginExecutionError(plugin_id, "插件嵌套调用过深", "ExecutionDepthError")
        submitted_at = monotonic()
        caller_context = copy_context()
        caller_context.run(_sync_depth.set, depth + 1)
        if deadline is not None:
            caller_context.run(_sync_deadline.set, deadline)

        def run_with_context():
            """在调用方上下文副本中执行插件调用，前后关闭过期数据库连接并上报沙箱计时。"""
            started_at = monotonic()
            wait_ms = max(0.0, (started_at - submitted_at) * 1000.0)

            def invoke():
                """进入插件上下文并在导入守卫与运行期守卫双重保护下执行目标函数，异常归一化。"""
                token = enter_plugin_context(plugin_id, permissions, plugin_dir, sandbox_disabled)
                context = _plugin_context.get()
                try:
                    target = func.__func__
                except AttributeError:
                    target = func
                try:
                    context['callable_globals'] = target.__globals__
                except AttributeError:
                    context['callable_globals'] = None
                try:
                    with _execution_import_guard(), runtime_guard():
                        return func(*args, **kwargs)
                except ImportError as error:
                    from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

                    dump_id = capture_plugin_error_dump(
                        plugin_id,
                        error,
                        context=PluginDumpContext(phase="plugin.sandbox.import", callable_name=_callable_diagnostic_name(func)),
                    ) or ""
                    message, _trace, sensitive = _safe_execution_failure(error)
                    Log.bind(plugin_id=plugin_id).warning(f"[PluginSandbox] 插件 {plugin_id} 导入被阻止: {message}")
                    raise PluginExecutionError(
                        plugin_id,
                        f"导入被阻止: {message}",
                        type(error).__name__,
                        dump_id=dump_id,
                    ) from (None if sensitive else error)
                except PluginExecutionError:
                    raise
                except Exception as error:
                    from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump

                    dump_id = capture_plugin_error_dump(
                        plugin_id,
                        error,
                        context=PluginDumpContext(phase="plugin.sandbox", callable_name=_callable_diagnostic_name(func)),
                    ) or ""
                    message, trace, sensitive = _safe_execution_failure(error)
                    Log.bind(plugin_id=plugin_id).error(f"[PluginSandbox] 插件 {plugin_id} 执行出错: {message}{trace}")
                    retryable, retry_after = _plugin_retry_metadata(error)
                    raise PluginExecutionError(
                        plugin_id,
                        message,
                        type(error).__name__,
                        retryable=retryable,
                        retry_after=retry_after,
                        outcome_unconfirmed=_plugin_outcome_unconfirmed(error),
                        dump_id=dump_id,
                    ) from (None if sensitive else error)
                finally:
                    exit_plugin_context(token)

            with host_runtime_context():
                _close_worker_connections()
            try:
                if deadline is not None and monotonic() >= deadline:
                    raise PluginExecutionError(plugin_id, "插件排队超时", "TimeoutError", retryable=True)
                return caller_context.run(invoke)
            finally:
                exec_ms = max(0.0, (monotonic() - started_at) * 1000.0)
                try:
                    with host_runtime_context():
                        from src.apps.performance.diagnostics import record_sandbox_timing

                        caller_context.run(record_sandbox_timing, wait_ms, exec_ms)
                except Exception:
                    pass
                with host_runtime_context():
                    _close_worker_connections()

        if route_slots is not None and not route_slots.acquire(blocking=False):
            raise PluginExecutionError(
                plugin_id, "日志导出并发已满", PLUGIN_SYNC_CAPACITY_ERROR_TYPE,
                retryable=True, retry_after=PLUGIN_SYNC_CAPACITY_RETRY_AFTER,
            )
        slots = self._nested_slots[depth] if depth else self._sync_execution_slots
        if not slots.acquire(timeout=queue_timeout):
            if route_slots is not None:
                route_slots.release()
            Log.error(
                f"[PluginSandbox] 插件 {plugin_id} 同步执行容量已耗尽"
                f"（{queue_timeout}s 内无可用槽位）"
            )
            raise PluginExecutionError(
                plugin_id,
                "同步执行容量已耗尽",
                PLUGIN_SYNC_CAPACITY_ERROR_TYPE,
                retryable=True,
                retry_after=PLUGIN_SYNC_CAPACITY_RETRY_AFTER,
            )
        try:
            future = self._execution_pool(depth, route_slots is not None).submit(run_with_context)
        except Exception:
            slots.release()
            if route_slots is not None:
                route_slots.release()
            raise

        def release_slots(_future):
            """任务完成后释放并发槽位与专用路由槽位。"""
            slots.release()
            if route_slots is not None:
                route_slots.release()

        future.add_done_callback(release_slots)
        return future

    async def execute_safe_async(self, plugin_id: str, func: Callable, *args, permissions: Optional[List[str]] = None,
                                 plugin_dir: str = None, sandbox_disabled: bool = False, **kwargs) -> Any:
        """异步执行插件函数：协程函数直接 await，普通函数委托同步执行器。

        应用插件级超时，并把超时、导入被阻止与执行错误归一化为 PluginExecutionError。

        Args:
            plugin_id: 插件标识。
            func: 待执行的插件函数。
            *args: 位置参数。
            permissions: 插件已声明权限列表。
            plugin_dir: 插件源码目录。
            sandbox_disabled: 是否关闭沙箱。
            **kwargs: 关键字参数。

        Returns:
            插件函数的返回值。

        Raises:
            PluginExecutionError: 执行超时、导入被阻止或执行出错时。
        """
        token = enter_plugin_context(plugin_id, permissions, plugin_dir, sandbox_disabled)
        context = _plugin_context.get()
        try:
            target = func.__func__
        except AttributeError:
            target = func
        try:
            context['callable_globals'] = target.__globals__
        except AttributeError:
            context['callable_globals'] = None
        try:
            timeout = self._execution_timeouts.get(plugin_id, self._default_timeout)

            async def invoke():
                """异步调用体：协程函数直接 await，普通函数委托同步执行器并包装可等待结果。"""
                if asyncio.iscoroutinefunction(func):
                    return await func(*args, **kwargs)
                future = self._submit_sync(plugin_id, func, args, kwargs, permissions, plugin_dir,
                                           sandbox_disabled, None, 0, deadline=min(
                                               monotonic() + timeout, _sync_deadline.get() or float("inf"),
                                           ))
                result = await asyncio.wrap_future(future)
                if inspect.isawaitable(result):
                    return await result
                return result

            with _execution_import_guard(), runtime_guard():
                return await asyncio.wait_for(invoke(), timeout=timeout)
        except PluginExecutionError:
            raise
        except asyncio.TimeoutError as error:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump_async

            dump_id = await capture_plugin_error_dump_async(
                plugin_id,
                error,
                context=PluginDumpContext(phase="plugin.sandbox.timeout", callable_name=_callable_diagnostic_name(func), extra={"timeout_seconds": timeout}),
            ) or ""
            Log.bind(plugin_id=plugin_id).error(f"[PluginSandbox] 插件 {plugin_id} 执行超时 ({timeout}s)")
            raise PluginExecutionError(plugin_id, f"执行超时 ({timeout}s)", 'TimeoutError', dump_id=dump_id)
        except ImportError as e:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump_async

            dump_id = await capture_plugin_error_dump_async(
                plugin_id,
                e,
                context=PluginDumpContext(phase="plugin.sandbox.import", callable_name=_callable_diagnostic_name(func)),
            ) or ""
            message, _trace, sensitive = _safe_execution_failure(e)
            Log.bind(plugin_id=plugin_id).warning(f"[PluginSandbox] 插件 {plugin_id} 导入被阻止: {message}")
            raise PluginExecutionError(plugin_id, f"导入被阻止: {message}", type(e).__name__, dump_id=dump_id) from (None if sensitive else e)
        except Exception as e:
            from src.apps.plugin.core.crash_dump import PluginDumpContext, capture_plugin_error_dump_async

            dump_id = await capture_plugin_error_dump_async(
                plugin_id,
                e,
                context=PluginDumpContext(phase="plugin.sandbox", callable_name=_callable_diagnostic_name(func)),
            ) or ""
            message, trace, sensitive = _safe_execution_failure(e)
            Log.bind(plugin_id=plugin_id).error(f"[PluginSandbox] 插件 {plugin_id} 执行出错: {message}{trace}")
            retryable, retry_after = _plugin_retry_metadata(e)
            raise PluginExecutionError(
                plugin_id,
                message,
                type(e).__name__,
                retryable=retryable,
                retry_after=retry_after,
                dump_id=dump_id,
            ) from (None if sensitive else e)
        finally:
            exit_plugin_context(token)

    def set_timeout(self, plugin_id: str, seconds: int):
        """设置插件级执行超时秒数。"""
        self._execution_timeouts[plugin_id] = seconds

    def reset_timeout(self, plugin_id: str):
        """恢复插件默认执行超时，避免清单移除声明后沿用旧值。"""
        self._execution_timeouts.pop(plugin_id, None)

    def _resolve_timeout(self, plugin_id: str, override) -> int:
        """解析单次执行超时：显式 override 优先，其次插件级配置，最后全局默认。"""
        if override is None:
            return self._execution_timeouts.get(plugin_id, self._default_timeout)
        seconds = int(override)
        if not 1 <= seconds <= 3600:
            raise ValueError(f"执行超时必须在 1..3600 秒内: {seconds}")
        return seconds


def _safe_execution_failure(error: Exception) -> tuple[str, str, bool]:
    """仅在原始输出通道内抑制异常值与 traceback 格式化。"""
    from src.apps.plugin.core.crash_dump import current_sensitive_diagnostic_message

    message=current_sensitive_diagnostic_message(error)
    if message is not None:
        return message, "", True
    return str(error), "\n" + traceback.format_exc(), False


class PluginExecutionError(Exception):
    """插件执行错误：携带插件标识、错误类型、重试元数据与转储标识。"""

    def __init__(
        self,
        plugin_id: str,
        message: str,
        error_type: str = '',
        *,
        retryable: bool = False,
        retry_after: int | None = None,
        dump_id: str = '',
        outcome_unconfirmed: bool = False,
    ):
        """初始化执行错误。

        Args:
            plugin_id: 发生错误的插件标识。
            message: 错误信息。
            error_type: 错误类型名；缺省为类名。
            retryable: 是否可重试。
            retry_after: 建议重试等待秒数。
            dump_id: 崩溃转储标识。
            outcome_unconfirmed: 外部副作用结果是否未确认。
        """
        self.outcome_unconfirmed = outcome_unconfirmed
        self.plugin_id = plugin_id
        self.message = message
        self.error_type = error_type or self.__class__.__name__
        self.retryable = retryable
        self.retry_after = retry_after
        self.dump_id = dump_id
        super().__init__(f"插件 {plugin_id} 执行错误: {message}")

    def to_dict(self):
        """序列化为响应字典；存在转储标识时一并携带。"""
        data = {
            'plugin_id': self.plugin_id,
            'error_type': self.error_type,
            'message': self.message,
            'retryable': self.retryable,
            'retry_after': self.retry_after,
        }
        if self.dump_id:
            data['dump_id'] = self.dump_id
        return data


class PluginExecutionUnconfirmed(PluginExecutionError):
    """调用已开始，但无法确认外部副作用或终态。"""


def _plugin_outcome_unconfirmed(error: Exception) -> bool:
    """判断错误是否非插件受控的 PluginError 体系（执行结果未确认）。"""
    from src.plugin_sdk.errors import PluginError

    return not isinstance(error, PluginError)


def _plugin_retry_metadata(error: Exception) -> tuple[bool, int | None]:
    """从 PluginError 提取可重试与重试等待元数据；其他异常返回不可重试。"""
    from src.plugin_sdk.errors import PluginError

    if not isinstance(error, PluginError):
        return False, None
    return error.retryable, error.retry_after
