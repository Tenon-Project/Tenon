"""安装修复插件的独立加载集成测试：不含数据插件时也能完成加载与工具注册。"""
import shutil

import pytest

from src.apps.agent.models import AgentOperationModule
from src.apps.plugin.core.manager import plugin_manager
from src.apps.plugin.models import Plugin
from src.apps.plugin.permissions import get_manifest_approval_ids
from src.tests.plugin_modules import plugin_paths_for


@pytest.mark.django_db(transaction=True)
def test_repair_agent_loads_without_a_data_plugin(settings, tmp_path):
    """插件在无数据模型依赖时应能加载，并向宿主注册 Agent 工具模块。

    Args:
        settings: pytest-django 注入的设置对象，用于指向临时插件目录。
        tmp_path: pytest 注入的临时目录，作为内置与外置插件根。
    """
    paths = plugin_paths_for(__file__)
    settings.BUILTIN_PLUGINS_DIR = str(tmp_path / 'builtin')
    settings.PLUGINS_DIR = str(tmp_path / 'external')
    settings.DATA_DIR = tmp_path
    manifest = paths.load_manifest()
    owner = manifest['id']
    directory = tmp_path / 'builtin' / owner
    directory.mkdir(parents=True)
    shutil.copy2(paths.manifest, directory)
    shutil.copytree(paths.backend, directory / 'backend')
    Plugin.objects.create(
        name=owner, status='enabled', is_builtin=True, directory_name=owner,
        manifest=manifest, approved_permissions=get_manifest_approval_ids(manifest),
    )
    try:
        plugin_manager.load_all_plugins()
        assert plugin_manager.registry.get_plugin(owner) is not None
        assert AgentOperationModule.objects.filter(module_id=owner).exists()
    finally:
        plugin_manager._unload_runtime_plugin(owner)
