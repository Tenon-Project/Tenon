"""所有插件共用的 conftest —— 隔离各插件的导入命名空间。

各插件都自带一份独立的 ``backend/`` 副本，以及自己的 ``tests/`` 辅助包
（``e2e/``、``security/`` …）。同一会话里跑多个插件的测试套件意味着
``sys.modules`` 与 ``sys.path`` 是共享的，因此为某个插件缓存的模块可能被
另一个插件复用；先前插件里的**常规包**还会遮蔽后续插件的**命名空间包**。

两类冲突需要分别处理：

* **辅助包**（``e2e/``、``security/`` …）整体清除，因为各插件的副本本就是
  不同的包。
* **测试模块**（``test_*.py``）只在*另一个*插件也发布了同名 stem 时才清除。
  插件自己的测试之间会按裸名互相导入（``from test_v3_lifecycle import
  _host``），所以它自己的副本必须保留，且当前正在收集的模块绝不能被丢弃。

``tests/`` 会被加入 ``sys.path``，使套件能按裸名导入同目录的辅助模块。这
会让 ``tests/`` 成为*顶层*模块的命名空间根，因此写了 ``from .sibling import
x`` 的套件需要它的 ``tests/`` 目录保持为真正的包（``tests/__init__.py``）；
子包内部的相对导入不受影响。

以上逻辑对插件目录树之外的测试全部是空操作。
"""
from __future__ import annotations

import sys
import warnings
from pathlib import Path

import pytest

_PLUGINS_DIR = Path(__file__).resolve().parent

# ``backend`` 恒需隔离：每个插件都自带一份有差异的副本。
_ALWAYS_ISOLATED: frozenset[str] = frozenset({"backend"})

# ``tests/`` 下通过 ``Path`` 而非 ``import`` 消费的夹具目录。多个插件共用
# 这些名字，但没有任何模块会导入它们。
_NON_IMPORTABLE_DIRS: frozenset[str] = frozenset({"__pycache__", "data", "logs"})


def _plugin_helper_packages(plugin_dir: Path) -> set[str]:
    """返回 *plugin_dir* 发布的、可按裸名导入的辅助包名。"""
    tests_dir = plugin_dir / "tests"
    if not tests_dir.is_dir():
        return set()
    return {
        entry.name
        for entry in tests_dir.iterdir()
        if entry.is_dir() and entry.name not in _NON_IMPORTABLE_DIRS
    }


def _plugin_test_modules(plugin_dir: Path) -> set[str]:
    """返回 *plugin_dir* 发布的、可按裸名导入的测试模块 stem。

    ``--import-mode=importlib`` 会给收集到的文件唯一的模块名，但测试仍可能
    按裸名导入同目录兄弟模块（``from test_http_api import _request``）。这类
    导入经 ``sys.modules``/``sys.path`` 解析，因此会在发布相同 stem 的插件
    之间冲突。
    """
    tests_dir = plugin_dir / "tests"
    if not tests_dir.is_dir():
        return set()
    return {
        path.stem
        for path in tests_dir.rglob("test_*.py")
        if "__pycache__" not in path.parts
    }


def _plugin_shared_modules(plugin_dir: Path) -> set[str]:
    """返回 *plugin_dir* 发布的、可按裸名导入的**非测试**辅助模块 stem。

    套件会发布同目录辅助模块（``_fixture_loader``、
    ``training_core_test_factories`` …），因为 ``tests/`` 在 ``sys.path`` 上，
    它们按裸名被导入。与 ``test_*.py`` 不同，这些不受上面的收集模块隔离覆盖，
    但冲突方式完全一样：先导入的插件胜出，后续插件都会把该辅助模块解析到
    错误的 ``__file__``。
    """
    tests_dir = plugin_dir / "tests"
    if not tests_dir.is_dir():
        return set()
    return {
        path.stem
        for path in tests_dir.rglob("*.py")
        if "__pycache__" not in path.parts
        and not path.name.startswith("test_")
        and path.name != "__init__.py"
    }


def _build_roots() -> dict[str, str]:
    """为磁盘上每个插件建立 插件 id → 绝对根目录 的映射。

    同时支持两种布局：平铺（``<root>/<plugin-id>/plugin.yaml``）与嵌套一层
    分组（``<root>/<group>/<plugin-id>/plugin.yaml``）。只有直接携带
    ``plugin.yaml`` 的目录才算插件；插件根下恰好存在的分组目录、缓存目录与
    辅助目录会被忽略，永不成为隔离目标。
    """
    roots: dict[str, str] = {}
    for entry in sorted(_PLUGINS_DIR.iterdir()):
        if not entry.is_dir() or "." in entry.name:
            continue
        if (entry / "plugin.yaml").is_file():
            roots[entry.name] = str(entry)
            continue
        # 一层分组目录：组内再扫一层
        for sub_entry in sorted(entry.iterdir()):
            if sub_entry.is_dir() and "." not in sub_entry.name and (sub_entry / "plugin.yaml").is_file():
                roots[sub_entry.name] = str(sub_entry)
    return roots


_PLUGIN_ROOTS: dict[str, str] = _build_roots()

_package_owners: dict[str, set[str]] = {}
_module_owners: dict[str, set[str]] = {}
_shared_module_owners: dict[str, set[str]] = {}
for _plugin_id, _root in _PLUGIN_ROOTS.items():
    for _name in _plugin_helper_packages(Path(_root)) | _ALWAYS_ISOLATED:
        _package_owners.setdefault(_name, set()).add(_plugin_id)
    for _name in _plugin_test_modules(Path(_root)):
        _module_owners.setdefault(_name, set()).add(_plugin_id)
    for _name in _plugin_shared_modules(Path(_root)):
        _shared_module_owners.setdefault(_name, set()).add(_plugin_id)

# ``__init__`` 由每个测试包发布；它本身从来不是裸名导入目标，清除它会破坏
# 包导入。
_COLLIDING_PACKAGES: frozenset[str] = _ALWAYS_ISOLATED | frozenset(
    name
    for name, owners in _package_owners.items()
    if len(owners) > 1 and name != "__init__"
)

_COLLIDING_TEST_MODULES: frozenset[str] = frozenset(
    name
    for name, owners in _module_owners.items()
    if len(owners) > 1 and name != "__init__"
)

# 多个插件发布的同目录辅助模块（``_fixture_loader`` …）。它们经 ``sys.path``
# 按裸名导入，因此一条过期缓存会静默解析到错误插件的目录。
_COLLIDING_SHARED_MODULES: frozenset[str] = frozenset(
    name
    for name, owners in _shared_module_owners.items()
    if len(owners) > 1 and name != "__init__"
)


_OWN_TEST_MODULES: dict[str, frozenset[str]] = {}


def _detect_plugin_id(path: Path) -> str | None:
    """返回 *path* 所属的插件 id；不在 ``plugins/`` 之下时返回 ``None``。

    内置根支持平铺（``<root>/<plugin-id>/``）与一层分组嵌套
    （``<root>/<group>/<plugin-id>/``）两种布局：从测试文件路径向上回溯，
    找到最近一个直接携带 ``plugin.yaml`` 且已登记为插件根的祖先目录
    （回溯不超过 ``_PLUGINS_DIR``），取其 basename。
    """
    try:
        current = path.resolve()
        current.relative_to(_PLUGINS_DIR)
    except ValueError:
        return None
    while True:
        if current.name in _PLUGIN_ROOTS and (current / "plugin.yaml").is_file():
            return current.name
        if current == _PLUGINS_DIR:
            return None
        parent = current.parent
        if parent == current:
            return None
        current = parent


def _own_test_modules(plugin_id: str) -> frozenset[str]:
    """返回 *plugin_id* 发布的测试模块 stem（带缓存）。"""
    cached = _OWN_TEST_MODULES.get(plugin_id)
    if cached is None:
        root = _PLUGIN_ROOTS.get(plugin_id)
        cached = frozenset() if root is None else frozenset(
            _plugin_test_modules(Path(root))
        )
        _OWN_TEST_MODULES[plugin_id] = cached
    return cached


def _purge_colliding_packages() -> None:
    """清除以冲突顶层包名发布的缓存模块。"""
    stale = [
        key for key in sys.modules if key.split(".", 1)[0] in _COLLIDING_PACKAGES
    ]
    for key in stale:
        del sys.modules[key]


def _purge_backend_packages() -> None:
    """只清除缓存的 ``backend`` 模块。

    用于测试之间：插件把已加载的实例保存在 ``backend/__init__`` 全局变量里，
    所以此处不得动辅助包。
    """
    stale = [
        key for key in sys.modules if key.split(".", 1)[0] in _ALWAYS_ISOLATED
    ]
    for key in stale:
        del sys.modules[key]


def _module_belongs_to_plugin(module: object, plugin_root: str) -> bool:
    """判断已导入模块的源文件是否位于 *plugin_root* 之下。"""
    origin = getattr(module, "__file__", None)
    if not isinstance(origin, str) or not origin:
        return False
    try:
        Path(origin).resolve().relative_to(Path(plugin_root).resolve())
    except (OSError, ValueError):
        return False
    return True


def _purge_colliding_test_modules(plugin_id: str, owning_module_name: str) -> None:
    """清除属于**其它**插件的同名兄弟测试模块缓存。

    两条约束保证安全：

    * 当前正在收集的模块必须保留 —— 清除它会让已收集的函数绑定到失效的模块
      对象上，并破坏模块级夹具；
    * 源文件位于归属插件根内的缓存模块必须保留 —— 它自己的测试之间按裸名
      互相导入，这些导入必须继续可用。

    归属判定按**源文件路径**而非模块名：即使某个插件恰好发布了同名 stem，
    它的外部副本仍必须被逐出。
    """
    plugin_root = _PLUGIN_ROOTS[plugin_id]
    stale = [
        key
        for key, module in tuple(sys.modules.items())
        if key in _COLLIDING_TEST_MODULES
        and key != owning_module_name
        and not _module_belongs_to_plugin(module, plugin_root)
    ]
    for key in stale:
        del sys.modules[key]


def _foreign_shared_module_owners(plugin_id: str) -> dict[str, str]:
    """返回当前缓存自**其它**插件的冲突辅助模块 stem。

    裸名辅助导入（``from _fixture_loader import load_test_module``）经
    ``sys.modules`` 解析，因此先前插件导入的副本会对之后所有插件胜出，辅助
    模块的路径解析会落在错误的 ``__file__`` 上。副本本身携带来源信息，所以
    这个冲突可以从缓存模块的源文件路径检测出来。
    """
    plugin_root = _PLUGIN_ROOTS.get(plugin_id)
    if plugin_root is None:
        return {}
    foreign: dict[str, str] = {}
    for key in _COLLIDING_SHARED_MODULES:
        module = sys.modules.get(key)
        if module is None:
            continue
        if _module_belongs_to_plugin(module, plugin_root):
            continue
        origin = getattr(module, "__file__", "")
        foreign[key] = str(origin)
    return foreign


def _purge_foreign_colliding_packages(plugin_id: str) -> None:
    """清除归属**其它**插件的冲突包缓存模块。

    ``pytest_collectstart`` 只隔离收集阶段，但先前长时间运行的插件仍可能在
    *运行期*导入自己的 ``e2e``/``security`` 辅助包（worker 路径、惰性导入），
    在 ``sys.modules`` 里留下外部副本。后续插件的相对导入（``from . import
    X``）会经 ``__package__`` 解析到那个外部包上。这里只清除外部副本，以保留
    归属插件自己的缓存热度。
    """
    plugin_root = _PLUGIN_ROOTS.get(plugin_id)
    if plugin_root is None:
        return
    stale = []
    for key, module in tuple(sys.modules.items()):
        if key.split(".", 1)[0] not in _COLLIDING_PACKAGES:
            continue
        if _module_belongs_to_plugin(module, plugin_root):
            continue
        stale.append(key)
    for key in stale:
        del sys.modules[key]


def _activate_plugin_root(plugin_id: str) -> None:
    """把 *plugin_id* 自己的导入路径提到最前。

    ``<plugin_root>/tests`` 排在最前，供按裸名导入同目录辅助模块的套件使用；
    随后是 ``<plugin_root>``，使 ``import backend`` 解析到本插件的副本。

    把 ``tests/`` 放进 ``sys.path`` 只会让它成为*顶层*模块的命名空间根。相对
    导入（``from .sibling import x``）仍可用，因为它们位于自带 ``__init__.py``
    的子包内（``tests/runtime/``、``tests/e2e/`` …）。
    """
    root = _PLUGIN_ROOTS[plugin_id]
    # 在索引 0 插入会反转顺序，因此把 tests/ 放在最后遍历。
    for candidate in (root, str(Path(root) / "tests")):
        if candidate in sys.path:
            sys.path.remove(candidate)
        sys.path.insert(0, candidate)


def _isolate(plugin_id: str, *, current_module: str = "") -> None:
    """复位共享模块状态，并把 *plugin_id* 的导入路径重新提到最前。

    其它插件的 ``tests/`` 目录仍留在 ``sys.path`` 上，只是被排到本插件条目
    之后。移除它们会破坏会话中后续被重新加载的插件：它的模块将无法再被导入，
    而半恢复状态的插件会重新注册自己的调度任务。
    """
    _purge_colliding_packages()
    _purge_colliding_test_modules(plugin_id, current_module)
    _activate_plugin_root(plugin_id)


def pytest_collectstart(collector: pytest.Collector) -> None:
    """在每个被收集模块导入之前隔离其导入命名空间。"""
    path = getattr(collector, "path", None)
    if path is None:
        return
    plugin_id = _detect_plugin_id(Path(str(path)))
    if plugin_id is None:
        return
    collected = Path(str(path))
    module_name = collected.stem if collected.suffix == ".py" else ""
    foreign = _foreign_shared_module_owners(plugin_id)
    if foreign:
        details = "\n".join(
            f"  {name}: 已导入自 {origin}" for name, origin in sorted(foreign.items())
        )
        warnings.warn(
            f"插件 {plugin_id} 的裸名辅助模块与其它插件同名，且当前已缓存外部副本。"
            "裸名导入会解析到错误插件目录；请改为按文件路径加载"
            f"（见 src/tests/plugin_modules.py）。\n{details}",
            pytest.PytestWarning,
            stacklevel=2,
        )
    _isolate(plugin_id, current_module=module_name)


@pytest.fixture(autouse=True)
def _isolate_plugin_imports(request: pytest.FixtureRequest) -> None:
    """让每个测试绑定到自己插件的 ``backend`` 模块。

    完全复刻原有行为：清除 ``backend`` 并把归属插件根提到最前。每个测试之间
    不再动别的任何东西 —— 在这里裁掉其它插件的 ``sys.path`` 条目，会让运行中途
    被重新加载的插件（前一个测试 unload 之后再 ``load_plugin``）重复注册调度
    任务，表现为 ``调度任务已存在`` 错误。
    """
    plugin_id = _detect_plugin_id(Path(str(request.fspath)))
    if plugin_id is None:
        yield
        return

    _purge_backend_packages()
    # 运行期相对导入（from . import X）经 __package__ 解析时命中
    # sys.modules 缓存：早前插件长跑留下的同名词包必须让位给当前插件。
    _purge_foreign_colliding_packages(plugin_id)
    # 复位插件沙箱 import 守卫：插件执行路径若在异常状态下退出，
    # 守卫 ContextVar 会保持激活并拦掉后续测试自身的相对导入
    # （sandbox._guarded_import），表现为 ModuleNotFoundError。
    try:
        from src.apps.plugin.core.sandbox import _plugin_context, _runtime_guard_active

        _runtime_guard_active.set(False)
        _plugin_context.set(None)
    except Exception:
        pass
    _activate_plugin_root(plugin_id)
    yield
    _purge_backend_packages()
