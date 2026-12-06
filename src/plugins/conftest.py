"""Shared conftest for all plugins — isolates per-plugin import namespaces.

Plugins ship divergent copies of ``backend/`` plus their own ``tests/`` helper
packages (``e2e/``, ``security/`` …).  Running several plugin suites in one
session means ``sys.modules`` and ``sys.path`` are shared, so a module cached
for one plugin can be reused for another — or a *regular* package in an earlier
plugin can shadow a *namespace* package in a later one.

Two distinct collisions need different treatment:

* **Helper packages** (``e2e/``, ``security/`` …) are purged wholesale, because
  each plugin's copy is a different package.
* **Test modules** (``test_*.py``) are only purged when *another* plugin also
  publishes that stem.  A plugin's own tests import each other by bare name
  (``from test_v3_lifecycle import _host``), so its own copies must survive,
  and the module currently being collected must never be dropped.

``tests/`` is put on ``sys.path`` so suites can import same-directory helpers by
bare name.  That turns ``tests/`` into a namespace root for *top-level* modules,
so a suite that writes ``from .sibling import x`` needs its ``tests/`` directory
to stay a real package (``tests/__init__.py``); relative imports inside
sub-packages are unaffected.

All of it is a no-op for tests outside the plugin directory tree.
"""
from __future__ import annotations

import sys
import warnings
from pathlib import Path

import pytest

_PLUGINS_DIR = Path(__file__).resolve().parent

# ``backend`` is always isolated: every plugin ships a divergent copy of it.
_ALWAYS_ISOLATED: frozenset[str] = frozenset({"backend"})

# Directories under ``tests/`` that hold fixtures consumed via ``Path`` rather
# than ``import``.  Several plugins share these names, but nothing imports them.
_NON_IMPORTABLE_DIRS: frozenset[str] = frozenset({"__pycache__", "data", "logs"})


def _plugin_helper_packages(plugin_dir: Path) -> set[str]:
    """Return bare-importable helper package names published by *plugin_dir*."""
    tests_dir = plugin_dir / "tests"
    if not tests_dir.is_dir():
        return set()
    return {
        entry.name
        for entry in tests_dir.iterdir()
        if entry.is_dir() and entry.name not in _NON_IMPORTABLE_DIRS
    }


def _plugin_test_modules(plugin_dir: Path) -> set[str]:
    """Return bare-importable test module stems published by *plugin_dir*.

    ``--import-mode=importlib`` gives collected files unique module names, but a
    test may still import a sibling by bare name (``from test_http_api import
    _request``).  Those imports resolve through ``sys.modules``/``sys.path`` and
    therefore collide across plugins that publish the same stem.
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
    """Return bare-importable **non-test** helper module stems published by *plugin_dir*.

    Suites publish same-directory helpers (``_fixture_loader``,
    ``training_core_test_factories`` …) that are imported by bare name because
    ``tests/`` sits on ``sys.path``.  Unlike ``test_*.py``, these are not covered
    by the collected-module isolation above, yet they collide exactly the same
    way: whichever plugin imports first wins, and every later plugin resolves
    the helper against the wrong ``__file__``.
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
    """Map plugin-id → absolute root for every plugin on disk.

    Supports both layouts: flat (``<root>/<plugin-id>/plugin.yaml``) and one
    nested group level (``<root>/<group>/<plugin-id>/plugin.yaml``).  Only
    directories carrying a ``plugin.yaml`` are plugins; group directories,
    caches and helper directories that happen to live under the plugin root
    are ignored so they never become an isolation target.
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

# ``__init__`` is published by every test package; it is never a bare-import
# target of its own, and purging it would break package imports.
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

# Same-directory helpers (``_fixture_loader`` …) published by several plugins.
# They are imported by bare name through ``sys.path``, so a stale entry silently
# resolves against the wrong plugin's directory.
_COLLIDING_SHARED_MODULES: frozenset[str] = frozenset(
    name
    for name, owners in _shared_module_owners.items()
    if len(owners) > 1 and name != "__init__"
)


_OWN_TEST_MODULES: dict[str, frozenset[str]] = {}


def _detect_plugin_id(path: Path) -> str | None:
    """Return the plugin id owning *path*, or ``None`` when outside ``plugins/``.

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
    """Return the test module stems published by *plugin_id* (cached)."""
    cached = _OWN_TEST_MODULES.get(plugin_id)
    if cached is None:
        root = _PLUGIN_ROOTS.get(plugin_id)
        cached = frozenset() if root is None else frozenset(
            _plugin_test_modules(Path(root))
        )
        _OWN_TEST_MODULES[plugin_id] = cached
    return cached


def _purge_colliding_packages() -> None:
    """Drop cached modules published under a colliding top-level package name."""
    stale = [
        key for key in sys.modules if key.split(".", 1)[0] in _COLLIDING_PACKAGES
    ]
    for key in stale:
        del sys.modules[key]


def _purge_backend_packages() -> None:
    """Drop only cached ``backend`` modules.

    Used between tests: plugins keep their loaded instance in a
    ``backend/__init__`` global, so helper packages must not be disturbed here.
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
    """Drop cached sibling test modules that belong to *other* plugins.

    Two constraints keep this safe:

    * the module currently being collected is preserved — purging it would
      leave collected functions bound to a dead module object and break
      module-level fixtures;
    * a cached module whose source file lives inside the owning plugin's root
      is preserved — its own tests import each other by bare name, and those
      imports must keep working.

    The ownership test is by **source path**, not by module name: a plugin that
    happens to publish the same stem must still get a foreign copy evicted.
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
    """Return colliding helper stems currently cached from *another* plugin.

    A bare-name helper import (``from _fixture_loader import load_test_module``)
    resolves through ``sys.modules``, so a copy imported by an earlier plugin
    wins for every later one and the helper resolves paths against the wrong
    ``__file__``.  The copy itself carries its origin, so the conflict is
    detectable from the cached module's source path.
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
    """Drop cached colliding-package modules owned by *other* plugins.

    ``pytest_collectstart`` isolates collection, but a long-running earlier
    plugin can still import its own ``e2e``/``security`` helper package at
    *runtime* (worker paths, lazy imports), leaving a foreign copy in
    ``sys.modules``.  A later plugin's relative imports (``from . import X``)
    then resolve through ``__package__`` into the foreign package.  Purge only
    foreign copies so the owning plugin's caches stay warm.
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
    """Prioritise *plugin_id*'s own import paths.

    ``<plugin_root>/tests`` goes first for suites that import same-directory
    helpers by bare name, then ``<plugin_root>`` so ``import backend`` resolves
    to the plugin's own copy.

    Putting ``tests/`` on ``sys.path`` makes it a namespace root for *top-level*
    modules only.  Relative imports (``from .sibling import x``) still work
    because they live inside sub-packages (``tests/runtime/``, ``tests/e2e/`` …)
    that keep their own ``__init__.py``.
    """
    root = _PLUGIN_ROOTS[plugin_id]
    # Inserting at index 0 reverses order, so list tests/ last.
    for candidate in (root, str(Path(root) / "tests")):
        if candidate in sys.path:
            sys.path.remove(candidate)
        sys.path.insert(0, candidate)


def _isolate(plugin_id: str, *, current_module: str = "") -> None:
    """Reset shared module state and re-prioritise *plugin_id*'s import paths.

    Other plugins' ``tests/`` dirs are left on ``sys.path`` but pushed behind
    this plugin's entries.  Removing them would break a plugin that is reloaded
    later in the session: its modules would no longer be importable, and a
    half-restored plugin re-registers its scheduler jobs.
    """
    _purge_colliding_packages()
    _purge_colliding_test_modules(plugin_id, current_module)
    _activate_plugin_root(plugin_id)


def pytest_collectstart(collector: pytest.Collector) -> None:
    """Isolate import namespaces before each collected module is imported."""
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
    """Keep each test bound to its own plugin's ``backend`` module.

    This mirrors the original behaviour exactly: purge ``backend`` and put the
    owning plugin root first.  Nothing else is touched per test — pruning other
    plugins' ``sys.path`` entries here makes a plugin that is reloaded mid-run
    (``load_plugin`` after a previous test unloaded it) register its scheduler
    jobs twice, which surfaces as ``调度任务已存在`` errors.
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
