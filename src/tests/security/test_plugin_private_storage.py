"""插件私有存储与托管目录的路径约束、权限与文件模式测试。"""

import stat

import pytest

from src.tests.security.test_host_process_security import _make_gateway


def test_private_storage_confines_paths_and_removes_world_readability(tmp_path, settings):
    """私有写入限制在插件目录内、收紧到 0600，并拒绝越界与超大写入。"""
    settings.DATA_DIR = tmp_path
    directory = tmp_path / "plugin-data" / "private-example"
    directory.mkdir(parents=True)
    gateway = _make_gateway(plugin_id="private-example", plugin_dir=tmp_path / "plugin", data_dir=directory, permissions=("file.write",))
    target = directory / "config.txt"
    target.write_text("old")
    target.chmod(0o644)
    gateway.call("storage.write_private", "config.txt", "private-value")
    assert target.read_text() == "private-value"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    with pytest.raises(PermissionError):
        gateway.call("storage.write_private", "../escaped.txt", "blocked")
    assert not (directory.parent / "escaped.txt").exists()
    with pytest.raises(ValueError):
        gateway.call("storage.write_private", "large.txt", "x" * (1024 * 1024 + 1))
    denied = _make_gateway(plugin_id="denied-example", plugin_dir=tmp_path / "other", data_dir=directory, permissions=())
    with pytest.raises(PermissionError):
        denied.call("storage.write_private", "config.txt", "unauthorized")
    assert target.read_text() == "private-value"


def test_managed_storage_requires_process_permission_and_confines_owner_changes(tmp_path, monkeypatch, settings):
    """托管目录需具备托管进程权限，目录与文件模式收紧且拒绝越界路径。"""
    settings.DATA_DIR = tmp_path
    from src.apps.core.host_process import services
    monkeypatch.setattr(services, "resolve_drop_privileges", lambda _: None)
    gateway = _make_gateway(plugin_id="managed-example", plugin_dir=tmp_path / "plugin", data_dir=tmp_path / "data", permissions=("file.write", "host.process.managed"))
    directory = gateway.call("storage.ensure_managed_dir", "private")
    gateway.call("storage.write_private", "private/config", "value", managed_reader=True)
    from pathlib import Path
    assert stat.S_IMODE(Path(directory).stat().st_mode) == 0o700
    assert stat.S_IMODE((Path(directory) / "config").stat().st_mode) == 0o600
    with pytest.raises(PermissionError):
        gateway.call("storage.ensure_managed_dir", "../outside")
    denied = _make_gateway(plugin_id="denied-example", plugin_dir=tmp_path / "denied", data_dir=tmp_path / "other", permissions=("file.write",))
    with pytest.raises(PermissionError):
        denied.call("storage.write_private", "private/config", "blocked", managed_reader=True)
    with pytest.raises(PermissionError):
        denied.call("storage.ensure_managed_dir", "private")
