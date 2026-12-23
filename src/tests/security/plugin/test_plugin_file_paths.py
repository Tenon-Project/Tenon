import socket
import errno
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from io import StringIO

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError

from src.apps.plugin.core.boundary_policy import find_plugin_path_violations
from src.apps.plugin.core.data_migration import migrate_plugin_data
from src.apps.plugin.core.file_paths import check_data_dir, validate_package_data
from src.apps.plugin.core.manager import plugin_manager
from src.apps.plugin.core.port_adapters import StoragePortAdapter
from src.apps.plugin.core.sandbox import _assert_file_access
from src.plugin_sdk.context import PluginContext
from src.tests.plugin_modules import plugin_paths_for
from src.tests.security.test_host_process_security import _make_gateway


@pytest.fixture
def source(tmp_path, settings):
    settings.DATA_DIR = tmp_path / "runtime"
    settings.BUILTIN_PLUGINS_DIR = tmp_path / "src" / "plugins"
    settings.PLUGINS_DIR = tmp_path / "plugins"
    root = settings.BUILTIN_PLUGINS_DIR / "group" / "sample"
    root.mkdir(parents=True)
    (root / "plugin.yaml").write_text("id: sample")
    return root


def test_resources_and_storage_are_separate(source, tmp_path, monkeypatch):
    monkeypatch.chdir(source)
    gateway = _make_gateway(plugin_id="sample", plugin_dir=source, data_dir=tmp_path / "runtime",
                            permissions=("file.read", "file.write"))
    ctx = PluginContext("sample", gateway)
    assert ctx.resources.read_text("plugin.yaml") == "id: sample"
    assert ctx.resources.read_bytes("plugin.yaml") == b"id: sample"
    ctx.storage.write("state.json", "{}")
    assert ctx.storage.read("state.json") == "{}"
    storage = StoragePortAdapter("sample", str(source))
    with storage.open_data_file("plugin.yaml", "w") as stream:
        stream.write("private")
    assert check_data_dir("sample").joinpath("plugin.yaml").read_text() == "private"
    assert ctx.storage.read("plugin.yaml") == "private"
    assert (source / "plugin.yaml").read_text() == "id: sample"
    assert not (source / "data").exists()
    (source / "link").symlink_to(check_data_dir("sample"))
    for path in ("../secret", "/etc", "C:/secret", "link/plugin.yaml", "data/config", ".git/config"):
        with pytest.raises((ValueError, PermissionError)):
            ctx.resources.read_text(path)
    with pytest.raises(ValueError):
        storage.data_path("../other")


def test_source_is_read_only_even_with_path_grant(source, settings):
    for target in (source, source.parent / "other", settings.PLUGINS_DIR / "external", check_data_dir("other")):
        with pytest.raises(PermissionError):
            _assert_file_access("sample", ["file.path"], str(source), str(target / "file"), write=True)
    _assert_file_access("sample", ["file.write"], str(source), str(check_data_dir("sample") / "file"), write=True)
    check_data_dir("sample").parent.mkdir(parents=True)
    check_data_dir("sample").symlink_to(source)
    with pytest.raises(PermissionError):
        check_data_dir("sample")


def test_manifest_isolation_and_path_check(source, tmp_path):
    script = source / "tests" / "nested" / "sample.py"
    script.parent.mkdir(parents=True)
    script.write_text("Path(__file__).resolve().parents[3]")
    script.with_suffix(".ts").write_text("import x from '../../../other'")
    paths = plugin_paths_for(script)
    paths.load_manifest()["id"] = "changed"
    assert paths.load_manifest()["id"] == "sample"
    paths.manifest.write_text("id: updated")
    assert paths.load_manifest()["id"] == "updated"
    assert len(list(find_plugin_path_violations(tmp_path))) == 2


def test_path_violation_depends_on_depth(source, tmp_path):
    """``../../../`` 越界判定取决于文件深度：深于插件根 3 层内的相对导入
    3 层上跳最多落到插件根，属插件内部引用不越界；浅于则越出插件根，判违规。

    这是对 ``find_plugin_path_violations`` 深度豁免的回归保护——豁免只为
    消除插件内深层引用的误判，不得让真正的越界（浅层引用）漏判。
    """
    shallow = source / "tests" / "shallow.ts"
    shallow.parent.mkdir(parents=True)
    shallow.write_text("import a from '../../../outside'")
    deep = source / "tests" / "a" / "b"
    deep.mkdir(parents=True)
    deep_file = deep / "deep.ts"
    deep_file.write_text("import b from '../../../frontend/Comp.vue'")
    violations = {v.path for v in find_plugin_path_violations(tmp_path)}
    assert str(shallow.relative_to(tmp_path)) in violations
    assert str(deep_file.relative_to(tmp_path)) not in violations


@pytest.mark.parametrize("relative,expression,violates", [
    ("python/service/build.py", "Path(__file__).resolve().parents[2] / \"deploy\"", False),
    ("tests/security/test_paths.py", "Path(__file__).parent.parent.parent / \"deploy\"", False),
    ("tests/security/test_paths.py", "Path(__file__).resolve().parents[3]", True),
    ("tests/test_paths.py", "Path(__file__).parent.parent.parent", True),
    ("plugin.py", "Path(__file__).parents[1]", True),
    ("plugin.py", "Path(__file__).parents[0]", False),
])
def test_python_path_boundary_uses_actual_parent_depth(source, tmp_path, relative, expression, violates):
    path = source / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(expression)
    violations = {v.path for v in find_plugin_path_violations(tmp_path)}
    assert (str(path.relative_to(tmp_path)) in violations) is violates


def test_offline_migration(source, monkeypatch):
    monkeypatch.setattr(plugin_manager, "discover_all_plugin_dirs", lambda: [(str(source), "sample", True)])
    monkeypatch.setattr(plugin_manager._loader, "load_manifest", lambda _: {"id": "sample"})
    monkeypatch.chdir(source)
    legacy = source / "data"
    (legacy / "empty").mkdir(parents=True)
    assert not migrate_plugin_data(str(source), "sample")
    (legacy / "config").write_text("original")
    if hasattr(socket, "AF_UNIX"):
        with socket.socket(socket.AF_UNIX) as sock:
            sock.bind("data/service.sock")
    with pytest.raises(ValueError):
        validate_package_data(str(source))
    target = check_data_dir("sample")
    call_command("migrate_plugin_files", stdout=StringIO())
    assert not target.exists()
    target.mkdir(parents=True)
    with pytest.raises(CommandError):
        call_command("migrate_plugin_files", apply=True)
    target.rmdir()
    link = legacy / "link"
    link.symlink_to(source)
    with pytest.raises(CommandError):
        call_command("migrate_plugin_files", apply=True)
    link.unlink()
    for _ in range(2):
        call_command("migrate_plugin_files", apply=True, stdout=StringIO())
    assert not legacy.exists()
    assert (target / "config").read_text() == "original"
    if hasattr(socket, "AF_UNIX"):
        assert (target / "service.sock").is_socket()


def test_loader_migrates_before_import(source, monkeypatch):
    from src.apps.plugin.core.loader import PluginLoader

    loader = PluginLoader()
    legacy = source / "data"
    legacy.mkdir()
    (legacy / "state").write_text("saved")
    monkeypatch.setattr(loader, "load_manifest", lambda _: {"id": "sample", "permissions": []})

    class ImportReached(Exception):
        pass

    def inspect_data(*args):
        assert not legacy.exists()
        assert (check_data_dir("sample") / "state").read_text() == "saved"
        raise ImportReached

    monkeypatch.setattr(loader, "_find_plugin_class", inspect_data)
    for _ in range(2):
        with pytest.raises(ImportReached):
            loader.load_plugin(str(source))


def test_parallel_migration_and_conflict(source):
    legacy = source / "data"
    legacy.mkdir()
    (legacy / "state").write_text("first")
    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: migrate_plugin_data(str(source), "sample"), range(32)))
    assert sum(results) == 1
    legacy.mkdir()
    (legacy / "state").write_text("second")
    with pytest.raises(FileExistsError):
        migrate_plugin_data(str(source), "sample")
    assert (legacy / "state").read_text() == "second"
    assert (check_data_dir("sample") / "state").read_text() == "first"


def test_cross_mount_retry_after_publication(source, monkeypatch):
    legacy = source / "data"
    legacy.mkdir()
    (legacy / "state").write_text("first")
    target = check_data_dir("sample")
    rename = os.rename

    def interrupted(old, new):
        if Path(old) == legacy:
            raise OSError(errno.EXDEV, "cross-device")
        rename(old, new)
        raise InterruptedError

    with monkeypatch.context() as context:
        context.setattr(os, "rename", interrupted)
        with pytest.raises(InterruptedError):
            migrate_plugin_data(str(source), "sample")
    assert (target / "state").read_text() == "first"
    assert migrate_plugin_data(str(source), "sample", dry_run=True)
    (legacy / "state").write_text("changed")
    with pytest.raises(ValueError):
        migrate_plugin_data(str(source), "sample")
    assert (legacy / "state").read_text() == "changed"
    (legacy / "state").write_text("first")
    assert migrate_plugin_data(str(source), "sample")
    assert not legacy.exists()
    assert not migrate_plugin_data(str(source), "sample")


def test_processes_share_one_migration(source, settings):
    legacy = source / "data"
    legacy.mkdir()
    (legacy / "state").write_text("saved")
    script = """
import sys
from pathlib import Path
from django.conf import settings
from src.apps.plugin.core.data_migration import migrate_plugin_data
settings.configure(DATA_DIR=Path(sys.argv[1]))
sys.stdin.readline()
print(migrate_plugin_data(sys.argv[2], "sample"))
"""
    children = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(settings.DATA_DIR), str(source)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
        )
        for _ in range(3)
    ]
    try:
        for process in children:
            process.stdin.write("start\n")
            process.stdin.flush()
        results = [process.communicate(timeout=30)[0].strip() for process in children]
        assert sorted(results) == ["False", "False", "True"]
        assert (check_data_dir("sample") / "state").read_text() == "saved"
    finally:
        for process in children:
            if process.poll() is None:
                process.kill()
                process.communicate()
