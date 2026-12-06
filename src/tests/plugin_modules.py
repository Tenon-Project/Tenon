"""插件测试共享的按路径模块加载与目录定位工具。

插件目录名带连字符（``training-core`` / ``training-workspace``），
``plugins.<id>.backend`` 不是合法 Python 包路径，无法用常规 ``import`` 导入。
宿主加载器用 ``spec_from_file_location`` 手工注册这一命名空间；测试若各自
复刻该逻辑，就会在多个插件之间产生重复实现与不一致的副作用边界。

本模块提供两个入口：

* :func:`resolve_plugin_dir` —— 在全部已配置插件根（含一层分组嵌套）中定位
  插件目录，复用宿主的 ``discover_all_plugin_dirs`` 以保证与运行期一致。
* :func:`load_plugin_module` —— 按文件路径加载插件内模块，并注册
  ``plugins`` / ``plugins.<id>`` / ``plugins.<id>.backend`` 三层包对象，使模块
  内部的相对导入（``from .adapters import x``）可解析。

两个入口都不使用反射；返回值与异常都是显式的。
"""
from __future__ import annotations

import importlib.util
import sys
import types
from pathlib import Path
from types import ModuleType

__all__ = ['ensure_plugin_namespace', 'load_plugin_module', 'resolve_plugin_dir']


def _manager():
    """返回宿主插件管理器（延迟导入，避免测试收集期加载 Django 应用）。"""
    from src.apps.plugin.core.manager import plugin_manager

    return plugin_manager


def resolve_plugin_dir(plugin_id: str) -> Path:
    """在全部插件根中定位插件目录。

    内置根可能多嵌套一层分组目录（``<root>/<group>/<plugin-id>/``），外置根
    为平铺布局，两种形态都要覆盖。定位走宿主的
    ``discover_all_plugin_dirs``，使测试看到与运行期完全一致的插件集合。

    Args:
        plugin_id: 插件目录名（即 ``plugin.yaml`` 所在目录的 basename）。

    Returns:
        插件目录的绝对路径。

    Raises:
        LookupError: 全部插件根中都没有该插件。
    """
    plugin_id = str(plugin_id).strip()
    if not plugin_id:
        raise ValueError('plugin_id 不能为空')
    for plugin_dir, dir_name, _is_builtin in _manager().discover_all_plugin_dirs():
        if dir_name == plugin_id:
            return Path(plugin_dir)
    raise LookupError(f'无法定位插件目录: {plugin_id}')


def _ensure_namespace_packages(plugin_dir: Path, *, exec_package_init: bool) -> str:
    """注册 ``plugins`` / ``plugins.<id>`` / ``plugins.<id>.backend`` 三层包对象。

    Args:
        plugin_dir: 插件目录绝对路径。
        exec_package_init: 为真时执行 ``backend/__init__.py``，使模块获得真实的
            插件上下文与 SDK 绑定（副作用较大）；为假时只建立空包对象，仅用于
            解析相对导入。

    Returns:
        ``plugins.<id>.backend`` 包名。

    Raises:
        RuntimeError: ``exec_package_init`` 为真但 ``backend/__init__.py`` 缺失
            或无法加载。
    """
    plugin_id = plugin_dir.name
    package_root = plugin_dir / 'backend'
    if 'plugins' not in sys.modules:
        top = types.ModuleType('plugins')
        top.__path__ = []  # 命名空间包：子包由下方逻辑逐个注册
        sys.modules['plugins'] = top
    mid_name = f'plugins.{plugin_id}'
    if mid_name not in sys.modules:
        mid = types.ModuleType(mid_name)
        mid.__package__ = mid_name
        mid.__path__ = [str(plugin_dir)]
        sys.modules[mid_name] = mid
    package_name = f'{mid_name}.backend'
    existing = sys.modules.get(package_name)
    if existing is not None:
        return package_name
    if not exec_package_init:
        package = types.ModuleType(package_name)
        package.__package__ = package_name
        package.__path__ = [str(package_root)]
        sys.modules[package_name] = package
        return package_name
    init_file = package_root / '__init__.py'
    if not init_file.is_file():
        raise RuntimeError(f'插件 {plugin_id} 缺少 backend/__init__.py')
    spec = importlib.util.spec_from_file_location(
        package_name,
        init_file,
        submodule_search_locations=[str(package_root)],
    )
    if spec is None or spec.loader is None:
        raise RuntimeError(f'无法加载插件包: {plugin_id}/backend/__init__.py')
    package = importlib.util.module_from_spec(spec)
    sys.modules[package_name] = package
    spec.loader.exec_module(package)
    return package_name


def ensure_plugin_namespace(plugin_id: str, *, exec_package_init: bool = False) -> str:
    """注册插件包命名空间但不加载具体模块。

    供测试在收集阶段先建立 ``plugins.<id>.backend``，使模块级的
    ``from plugins.<id>.backend import x`` 可解析。

    Args:
        plugin_id: 插件目录名。
        exec_package_init: 是否执行 ``backend/__init__.py``。

    Returns:
        注册的 backend 包名。
    """
    plugin_dir = resolve_plugin_dir(plugin_id)
    return _ensure_namespace_packages(plugin_dir, exec_package_init=exec_package_init)


def load_plugin_module(
    plugin_id: str,
    relative_path: str,
    *,
    exec_package_init: bool = False,
) -> ModuleType:
    """按文件路径加载插件内模块，并注册其所属包命名空间。

    Args:
        plugin_id: 插件目录名。
        relative_path: 相对 ``backend/`` 的模块路径，不含 ``.py``，用 ``/`` 分隔
            （例如 ``'services/docker_spec'``）。
        exec_package_init: 是否执行 ``backend/__init__.py``。默认不执行，避免触发
            插件绑定副作用；需要真实插件上下文时显式置真。

    Returns:
        已执行的模块对象。同一 ``plugin_id`` + ``relative_path`` 重复调用返回缓存。

    Raises:
        RuntimeError: 模块文件不存在或无法构造 loader。
    """
    relative = str(relative_path).strip().strip('/')
    if not relative:
        raise ValueError('relative_path 不能为空')
    plugin_dir = resolve_plugin_dir(plugin_id)
    package_name = _ensure_namespace_packages(plugin_dir, exec_package_init=exec_package_init)
    module_name = f'{package_name}.{relative.replace("/", ".")}'
    cached = sys.modules.get(module_name)
    if cached is not None:
        return cached
    module_path = plugin_dir / 'backend' / f'{relative}.py'
    if not module_path.is_file():
        raise RuntimeError(f'插件模块不存在: {plugin_id}/backend/{relative}.py')
    spec = importlib.util.spec_from_file_location(module_name, module_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f'无法加载插件模块: {plugin_id}/backend/{relative}.py')
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module
