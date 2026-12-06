"""插件沙箱对第三方包导入资源的最小只读例外。"""

import sysconfig
import importlib.metadata
import os

import pytest

from src.apps.plugin.core.sandbox import _assert_file_access, trusted_internal_imports
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, runtime_guard
from src.apps.plugin.core.venv_manager import plugin_venv_manager


def _site_packages_path() -> str:
    return str(sysconfig.get_path("purelib"))


def test_trusted_import_can_read_installed_package_resources():
    with trusted_internal_imports():
        _assert_file_access(
            "sample-plugin",
            [],
            "/tmp/sample-plugin",
            _site_packages_path(),
            read=True,
        )


def test_trusted_import_cannot_read_arbitrary_host_paths():
    with trusted_internal_imports():
        with pytest.raises(PermissionError):
            _assert_file_access(
                "sample-plugin",
                [],
                "/tmp/sample-plugin",
                "/etc",
                read=True,
            )


def test_plugin_runtime_cannot_read_installed_package_paths():
    with pytest.raises(PermissionError):
        _assert_file_access(
            "sample-plugin",
            [],
            "/tmp/sample-plugin",
            _site_packages_path(),
            read=True,
        )


@pytest.fixture
def isolated_package(tmp_path, monkeypatch):
    plugin = tmp_path / 'plugins' / 'sample-plugin'
    plugin.mkdir(parents=True)
    monkeypatch.setenv('PLUGIN_VENV_ROOT', str(tmp_path / 'environments'))
    packages = plugin_venv_manager.site_packages_dir(str(plugin))
    from pathlib import Path
    metadata = Path(packages) / 'sandbox_dependency_fixture-1.2.3.dist-info'
    metadata.mkdir(parents=True)
    (metadata / 'METADATA').write_text('Metadata-Version: 2.1\nName: sandbox-dependency-fixture\nVersion: 1.2.3\n')
    monkeypatch.syspath_prepend(packages)
    return plugin, packages


def test_trusted_import_reads_its_own_isolated_package_metadata(isolated_package):
    plugin, _packages = isolated_package
    token = enter_plugin_context('sample-plugin', [], str(plugin), False)
    try:
        with runtime_guard(), trusted_internal_imports():
            assert importlib.metadata.version('sandbox-dependency-fixture') == '1.2.3'
            assert os.environ.get('PLUGIN_VENV_ROOT') is None
    finally:
        exit_plugin_context(token)


@pytest.mark.parametrize('case', ['runtime', 'other-plugin', 'write', 'symlink', 'identity'])
def test_isolated_import_resource_access_stays_read_only_and_owner_bound(isolated_package, tmp_path, case):
    plugin, packages = isolated_package
    from pathlib import Path
    target = packages
    if case == 'other-plugin':
        target = plugin_venv_manager.site_packages_dir(str(tmp_path / 'plugins' / 'other-plugin'))
    elif case == 'symlink':
        outside = tmp_path / 'outside'
        outside.mkdir()
        link = Path(packages) / 'escape'
        link.symlink_to(outside, target_is_directory=True)
        target = str(link)
    token = enter_plugin_context('forged-plugin' if case == 'identity' else 'sample-plugin', [], str(plugin), False)
    try:
        if case == 'runtime':
            with pytest.raises(PermissionError):
                _assert_file_access('sample-plugin', [], str(plugin), target, read=True)
        else:
            with trusted_internal_imports(), pytest.raises(PermissionError):
                _assert_file_access('sample-plugin', [], str(plugin), target, read=True, write=case == 'write')
    finally:
        exit_plugin_context(token)
