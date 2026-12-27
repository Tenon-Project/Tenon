"""插件模块加载并发安全回归测试：命名空间注册、迟到相对导入与失败清理。"""

from concurrent.futures import ThreadPoolExecutor
import importlib
import importlib.machinery
import sys
import threading
from uuid import uuid4

import pytest

from src.apps.plugin.core.loader import PluginLoader, PluginModuleLoadError


@pytest.fixture
def plugin_source(tmp_path):
    """构造含 dataclass 与迟到相对导入的样例插件目录，用例结束后清理 sys.modules。"""
    plugin_id = "module-sample-" + uuid4().hex[:12]
    plugin_dir = tmp_path / "family" / plugin_id
    backend = plugin_dir / "backend"
    backend.mkdir(parents=True)
    (backend / "__init__.py").write_text(
        "from __future__ import annotations\n"
        "from dataclasses import dataclass\n"
        "from src.plugin_sdk import Plugin\n"
        f"plugin = Plugin({plugin_id!r})\n"
        "@dataclass(frozen=True)\n"
        "class Value:\n"
        "    name: str = 'ready'\n"
        "def lazy_value():\n"
        "    from .late import answer\n"
        "    return answer\n"
    )
    (backend / "late.py").write_text("answer = 42\n")
    manifest = {"id": plugin_id, "name": "Module Sample", "version": "1.0.0", "api_version": 2}
    yield plugin_id, plugin_dir, backend, manifest
    prefix = f"plugins.{plugin_id}"
    for name in tuple(sys.modules):
        if name == prefix or name.startswith(prefix + "."):
            sys.modules.pop(name, None)
    root = sys.modules.get("plugins")
    if root is not None:
        root.__dict__.pop(plugin_id, None)


def load(source):
    """通过加载器手动装载样例插件的 backend 模块并返回插件类。"""
    plugin_id, _directory, backend, manifest = source
    return PluginLoader()._find_plugin_class(plugin_id, str(backend), manifest, sandbox_disabled=False, permissions=[])


def test_grouped_plugin_registers_parent_namespace_and_supports_late_relative_import(plugin_source):
    """分组布局插件应注册父命名空间，且 backend 内的迟到相对导入可正常解析。"""
    plugin_id, directory, _backend, _manifest = plugin_source
    assert f"plugins.{plugin_id}" not in sys.modules
    assert load(plugin_source) is not None
    parent = sys.modules[f"plugins.{plugin_id}"]
    module = sys.modules[f"plugins.{plugin_id}.backend"]
    assert parent.__path__ == [str(directory)]
    assert parent.__spec__.submodule_search_locations == [str(directory)]
    assert parent.backend is module
    assert module.lazy_value() == 42
    assert importlib.import_module(f"plugins.{plugin_id}.backend.late").answer == 42


def test_concurrent_manual_loads_cannot_remove_each_others_dataclass_module(plugin_source, monkeypatch):
    """并发手动加载不得互相摘除对方正在执行的模块，dataclass 定义应保持可用。"""
    plugin_id, _directory, _backend, _manifest = plugin_source
    entered, release = threading.Event(), threading.Event()
    original = importlib.machinery.SourceFileLoader.get_code
    calls = []

    def compile_entry(loader, fullname):
        """拦截首次 backend 编译以制造受控的并发窗口。"""
        if fullname == f"plugins.{plugin_id}.backend":
            calls.append(threading.get_ident())
            if len(calls) == 1:
                entered.set()
                assert release.wait(3)
        return original(loader, fullname)

    monkeypatch.setattr(importlib.machinery.SourceFileLoader, "get_code", compile_entry)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(load, plugin_source)
        try:
            assert entered.wait(3)
            second = executor.submit(load, plugin_source)
            with pytest.raises(TimeoutError):
                second.result(timeout=0.1)
            assert len(calls) == 1
        finally:
            release.set()
        assert first.result(timeout=5) is not None
        assert second.result(timeout=5) is not None
    module = sys.modules[f"plugins.{plugin_id}.backend"]
    assert module.Value().name == "ready"
    assert len(calls) == 2


def test_normal_import_waits_until_manual_entry_execution_finishes(plugin_source, monkeypatch):
    """普通 import 应等待手动加载入口执行完成，而不是读到半初始化模块。"""
    plugin_id, _directory, _backend, _manifest = plugin_source
    entered, release = threading.Event(), threading.Event()
    original = importlib.machinery.SourceFileLoader.get_code

    def compile_entry(loader, fullname):
        """拦截首次 backend 编译以阻塞手动加载线程。"""
        if fullname == f"plugins.{plugin_id}.backend":
            entered.set()
            assert release.wait(3)
        return original(loader, fullname)

    monkeypatch.setattr(importlib.machinery.SourceFileLoader, "get_code", compile_entry)
    with ThreadPoolExecutor(max_workers=2) as executor:
        first = executor.submit(load, plugin_source)
        try:
            assert entered.wait(3)
            imported = executor.submit(importlib.import_module, f"plugins.{plugin_id}.backend")
            with pytest.raises(TimeoutError):
                imported.result(timeout=0.1)
        finally:
            release.set()
        assert first.result(timeout=5) is not None
        assert imported.result(timeout=5).Value().name == "ready"


def test_failed_load_cleans_backend_but_keeps_parent_ready_for_retry(plugin_source):
    """加载失败应清理 backend 模块但保留父命名空间，修复源码后可直接重试。"""
    plugin_id, _directory, backend, _manifest = plugin_source
    source = backend / "__init__.py"
    valid = source.read_text()
    source.write_text("raise RuntimeError('entry failed')\n")
    with pytest.raises(PluginModuleLoadError):
        load(plugin_source)
    assert f"plugins.{plugin_id}.backend" not in sys.modules
    assert "backend" not in sys.modules[f"plugins.{plugin_id}"].__dict__
    source.write_text(valid)
    assert load(plugin_source) is not None
    assert sys.modules[f"plugins.{plugin_id}.backend"].lazy_value() == 42
