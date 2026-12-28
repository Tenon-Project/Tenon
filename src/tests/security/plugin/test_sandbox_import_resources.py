"""插件沙箱对第三方包导入资源的最小只读例外。"""

import sysconfig
import importlib.metadata
import os

import pytest

from src.apps.plugin.core.sandbox import _assert_file_access, trusted_internal_imports
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, runtime_guard
from src.apps.plugin.core.venv_manager import plugin_venv_manager


def _site_packages_path() -> str:
    """返回当前解释器的 site-packages 目录路径。"""
    return str(sysconfig.get_path("purelib"))


def test_trusted_import_can_read_installed_package_resources():
    """可信内部导入上下文允许读取已安装第三方包资源。"""
    with trusted_internal_imports():
        _assert_file_access(
            "sample-plugin",
            [],
            "/tmp/sample-plugin",
            _site_packages_path(),
            read=True,
        )


def test_trusted_import_cannot_read_arbitrary_host_paths():
    """可信内部导入上下文不放开任意宿主路径读取。"""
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
    """插件运行时守卫内读取 site-packages 被拒绝。"""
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
    """构造带独立虚拟环境与包元数据的插件目录。"""
    plugin = tmp_path / 'plugins' / 'sample-plugin'
    plugin.mkdir(parents=True)
    monkeypatch.setenv('PLUGIN_VENV_ROOT', str(tmp_path / 'environments'))
    packages = plugin_venv_manager.site_packages_dir(str(plugin))
    from pathlib import Path
    metadata = Path(packages) / 'sandbox_dependency_fixture-1.2.3.dist-info'
    metadata.mkdir(parents=True)
    # 仅写入最小元数据，用于验证包版本可被可信导入读取。
    (metadata / 'METADATA').write_text('Metadata-Version: 2.1\nName: sandbox-dependency-fixture\nVersion: 1.2.3\n')
    monkeypatch.syspath_prepend(packages)
    return plugin, packages


def test_trusted_import_reads_its_own_isolated_package_metadata(isolated_package):
    """可信导入可读自身隔离包的元数据，且看不到宿主环境变量。"""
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
    """隔离包资源访问保持只读，且严格绑定属主与插件目录。"""
    plugin, packages = isolated_package
    from pathlib import Path
    target = packages
    if case == 'other-plugin':
        # 其他插件的虚拟环境目录不得被读取。
        target = plugin_venv_manager.site_packages_dir(str(tmp_path / 'plugins' / 'other-plugin'))
    elif case == 'symlink':
        # 指向目录外的符号链接不得成为读取通道。
        outside = tmp_path / 'outside'
        outside.mkdir()
        link = Path(packages) / 'escape'
        link.symlink_to(outside, target_is_directory=True)
        target = str(link)
    # 伪装身份的用例验证上下文不被采信。
    token = enter_plugin_context('forged-plugin' if case == 'identity' else 'sample-plugin', [], str(plugin), False)
    try:
        if case == 'runtime':
            # 未进入可信导入上下文时一律拒绝。
            with pytest.raises(PermissionError):
                _assert_file_access('sample-plugin', [], str(plugin), target, read=True)
        else:
            with trusted_internal_imports(), pytest.raises(PermissionError):
                _assert_file_access('sample-plugin', [], str(plugin), target, read=True, write=case == 'write')
    finally:
        exit_plugin_context(token)
