"""插件测试隔离 conftest 的冲突识别与路径优先级测试。

测试本身不得点名具体插件（插件边界规则），因此所有插件 id 均从目录树
动态发现，只验证隔离机制本身。
"""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest


CONFTEST_PATH = Path(__file__).resolve().parents[2] / "plugins" / "conftest.py"


def _load_plugins_conftest():
    """把 ``plugins/conftest.py`` 作为独立模块加载，避免 pytest 插件语义。"""
    spec = importlib.util.spec_from_file_location(
        "plugins_shared_conftest_probe", CONFTEST_PATH,
    )
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def shared_conftest():
    """提供已加载的共享 conftest 模块供各测试探测。"""
    return _load_plugins_conftest()


def _plugin_ids(conftest_module) -> list[str]:
    """返回磁盘上全部插件 id。"""
    return sorted(conftest_module._PLUGIN_ROOTS)


def _plugins_with_tests(conftest_module) -> list[str]:
    """返回真正带 ``tests/`` 目录的插件 id。"""
    return [
        plugin_id
        for plugin_id in _plugin_ids(conftest_module)
        if (Path(conftest_module._PLUGIN_ROOTS[plugin_id]) / "tests").is_dir()
    ]


def test_backend_package_is_always_isolated(shared_conftest) -> None:
    """每个插件都有各自的 backend 副本，必须始终隔离。"""
    assert "backend" in shared_conftest._COLLIDING_PACKAGES


def test_colliding_packages_are_shared_by_several_plugins(shared_conftest) -> None:
    """冲突集合只应包含被多个插件发布的目录名。"""
    roots = shared_conftest._PLUGIN_ROOTS
    for name in shared_conftest._COLLIDING_PACKAGES:
        if name == "backend":
            continue
        owners = [
            plugin_id
            for plugin_id, root in roots.items()
            if (Path(root) / "tests" / name).is_dir()
        ]
        assert len(owners) > 1, f"{name} 只被 {owners} 发布，不应进入冲突集合"


def test_init_module_is_never_purged(shared_conftest) -> None:
    """``__init__`` 不是裸导入目标，清理它会破坏包导入。"""
    assert "__init__" not in shared_conftest._COLLIDING_PACKAGES


def test_detect_plugin_id_resolves_owned_paths(shared_conftest) -> None:
    """插件目录内的路径必须解析到其所属插件 id。"""
    for plugin_id in _plugins_with_tests(shared_conftest)[:5]:
        root = Path(shared_conftest._PLUGIN_ROOTS[plugin_id])
        assert shared_conftest._detect_plugin_id(root / "tests") == plugin_id


def test_detect_plugin_id_rejects_foreign_paths(shared_conftest) -> None:
    """仓库根目录不属于任何插件。"""
    assert shared_conftest._detect_plugin_id(CONFTEST_PATH.parents[1]) is None


def test_activate_plugin_root_prioritises_tests_then_root(shared_conftest) -> None:
    """插件 ``tests/`` 在最前（裸名导入同目录 helper），插件根紧随其后。

    该顺序对所有插件一致：相对导入只出现在 ``tests/`` 的子包内，子包保留
    自己的 ``__init__.py``，因此把 ``tests/`` 放上 ``sys.path`` 不影响它们。
    """
    for plugin_id in _plugins_with_tests(shared_conftest)[:3]:
        root = shared_conftest._PLUGIN_ROOTS[plugin_id]
        try:
            shared_conftest._activate_plugin_root(plugin_id)
            assert sys.path[0] == str(Path(root) / "tests")
            assert sys.path[1] == root
        finally:
            for candidate in (str(Path(root) / "tests"), root):
                if candidate in sys.path:
                    sys.path.remove(candidate)


def test_isolate_prioritises_own_plugin_paths(shared_conftest) -> None:
    """隔离只调整优先级与清理冲突包，不摘掉其它插件的 ``tests/`` 目录。

    摘除会破坏稍后被重新加载的插件：其模块不再可导入，半恢复状态会重复
    注册调度任务。因此这里断言"自身优先"而不断言"移除他人"。
    """
    plugins = _plugins_with_tests(shared_conftest)
    keep = plugins[0]
    keep_own = str(Path(shared_conftest._PLUGIN_ROOTS[keep]) / "tests")
    keep_root = shared_conftest._PLUGIN_ROOTS[keep]
    try:
        shared_conftest._isolate(keep)
        assert sys.path[0] == keep_own
        assert sys.path[1] == keep_root
    finally:
        for candidate in (keep_own, keep_root):
            if candidate in sys.path:
                sys.path.remove(candidate)


def test_module_ownership_is_decided_by_source_path(shared_conftest) -> None:
    """同 stem 的模块按源文件归属判定，不能只看模块名。"""
    import types

    plugins = _plugins_with_tests(shared_conftest)
    owner = plugins[0]
    other = next(plugin_id for plugin_id in plugins if plugin_id != owner)
    owner_root = shared_conftest._PLUGIN_ROOTS[owner]
    other_root = shared_conftest._PLUGIN_ROOTS[other]

    inside = types.ModuleType('probe_inside')
    inside.__file__ = str(Path(owner_root) / 'tests' / 'test_sample.py')
    outside = types.ModuleType('probe_outside')
    outside.__file__ = str(Path(other_root) / 'tests' / 'test_sample.py')

    assert shared_conftest._module_belongs_to_plugin(inside, owner_root) is True
    assert shared_conftest._module_belongs_to_plugin(outside, owner_root) is False


def test_foreign_copy_is_evicted_even_if_name_is_published_locally(
    shared_conftest, monkeypatch,
) -> None:
    """本插件也发布同名 stem 时，外来副本仍必须被清除。

    这是按名字保留逻辑的已知缺陷：``key in own`` 会把手里的外来模块一并
    放过，导致后续裸导入解析到错误目录。
    """
    import types

    plugins = _plugins_with_tests(shared_conftest)
    owner = plugins[0]
    other = next(plugin_id for plugin_id in plugins if plugin_id != owner)
    colliding = next(iter(shared_conftest._COLLIDING_TEST_MODULES))

    foreign = types.ModuleType(colliding)
    foreign.__file__ = str(
        Path(shared_conftest._PLUGIN_ROOTS[other]) / 'tests' / f'{colliding}.py'
    )
    monkeypatch.setitem(sys.modules, colliding, foreign)

    shared_conftest._purge_colliding_test_modules(owner, '')

    assert colliding not in sys.modules
