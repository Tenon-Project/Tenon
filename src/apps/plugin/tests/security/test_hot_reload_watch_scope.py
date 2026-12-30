"""热重载监视范围测试：仅精确排除测试目录，前端资产不触发卸载。"""
from pathlib import Path
from unittest.mock import MagicMock

import pytest

from src.apps.plugin.core.hot_reload import PluginHotReloadMonitor


def test_transient_reload_backoff(monkeypatch, tmp_path):
    from types import SimpleNamespace
    from src.apps.plugin.core import hot_reload

    manager = MagicMock()
    manager.reconcile_runtime_state.return_value = {}
    monitor = PluginHotReloadMonitor(manager)
    monkeypatch.setattr(monitor, "_enabled_plugin_rows", lambda: [("demo", str(tmp_path))])
    monkeypatch.setattr(monitor, "_can_reload", lambda plugin: True)
    monkeypatch.setattr(hot_reload, "time", SimpleNamespace(monotonic=lambda: now))
    manager.reload_plugin.side_effect = [OSError(), OSError(), None]
    monitor.scan_once()
    (tmp_path / "backend.py").write_text("value = 1")
    for now in (0, 1, 4, 5, 6, 14):
        assert monitor.scan_once() == []
    assert manager.reload_plugin.call_count == 2
    now = 15
    assert monitor.scan_once() == ["demo"]
    assert monitor.scan_once() == []


def test_pending_permission_waits_for_approval(monkeypatch, tmp_path):
    from src.apps.plugin.core.manager import PermissionNotApprovedError

    manager = MagicMock()
    manager.reconcile_runtime_state.return_value = {}
    monitor = PluginHotReloadMonitor(manager)
    monkeypatch.setattr(monitor, "_enabled_plugin_rows", lambda: [("demo", str(tmp_path))])
    monkeypatch.setattr(monitor, "_can_reload", lambda plugin: True)
    monitor.scan_once()
    (tmp_path / "backend.py").write_text("value = 1")
    manager.reload_plugin.side_effect = PermissionNotApprovedError("demo", ["data:write"])
    for _ in range(20):
        assert monitor.scan_once() == []
    manager.reload_plugin.assert_called_once()
    monitor._approvals["demo"] = frozenset({"data:write"})
    manager.reload_plugin.side_effect = None
    assert monitor.scan_once() == ["demo"]
    assert monitor.scan_once() == []


def test_only_exact_test_directory_is_excluded(tmp_path: Path) -> None:
    """验证仅精确的 tests 目录被忽略，同名前缀目录仍参与签名。"""
    monitor = PluginHotReloadMonitor(MagicMock())
    backend = tmp_path / 'backend'
    backend.mkdir()
    source = backend / 'tests_helpers.py'
    source.write_text('value = 1\n')
    before = monitor._plugin_signature(str(tmp_path))
    source.write_text('value = 123456789\n')
    assert monitor._plugin_signature(str(tmp_path)) != before
    assert not monitor._is_ignored(backend / 'test_plugin.py', tmp_path)
    assert not monitor._is_ignored(tmp_path / 'tests_helpers' / 'module.py', tmp_path)
    assert monitor._is_ignored(tmp_path / 'tests' / 'security' / 'case.py', tmp_path)


@pytest.mark.parametrize('suffix', ['.vue', '.ts', '.tsx', '.js', '.jsx', '.css', '.scss', '.html', '.json'])
def test_frontend_assets_do_not_unload_runtime(tmp_path: Path, suffix: str) -> None:
    """验证前端资产文件变化不触发插件重载或运行时卸载。"""
    manager = MagicMock()
    manager.reconcile_runtime_state.return_value = {'loaded': [], 'unloaded': []}
    monitor = PluginHotReloadMonitor(manager)
    monitor._enabled_plugin_rows = MagicMock(return_value=[('p1', str(tmp_path))])
    monitor._can_reload = MagicMock(return_value=True)
    (tmp_path / 'plugin.py').write_text('value = 1\n')
    assert monitor.scan_once() == []
    assets = tmp_path / 'frontend' / 'components'
    assets.mkdir(parents=True)
    asset = assets / ('Page' + suffix)
    asset.write_text('first version')
    assert monitor.scan_once() == []
    asset.write_text('updated version')
    assert monitor.scan_once() == []
    asset.unlink()
    assert monitor.scan_once() == []
    manager.reload_plugin.assert_not_called()


@pytest.mark.parametrize('path', ['frontend/plugin.py', 'frontend/schema.yaml', 'backend/frontend/Page.vue', 'backend/config.json', 'frontend_helpers/Page.vue', 'plugin.yaml'])
def test_runtime_files_remain_watched(tmp_path: Path, path: str) -> None:
    """验证运行时相关路径（含特殊命名前端文件）仍纳入监视签名。"""
    monitor = PluginHotReloadMonitor(MagicMock())
    asset = tmp_path / path
    asset.parent.mkdir(parents=True, exist_ok=True)
    asset.write_text('first version')
    before = monitor._plugin_signature(str(tmp_path))
    asset.write_text('updated version')
    assert monitor._plugin_signature(str(tmp_path)) != before
