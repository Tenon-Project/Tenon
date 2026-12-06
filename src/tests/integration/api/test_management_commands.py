"""管理命令集成测试"""
from django.test import TestCase


class ManagementCommandsTest(TestCase):
    """管理命令集成测试"""

    def test_migrate_permissions_to_lp_importable(self):
        """migrate_permissions_to_lp 命令可导入"""
        from src.apps.command_tool.management.commands.migrate_permissions_to_lp import Command
        assert Command.help

    def test_export_legacy_node_access_importable(self):
        """export_legacy_node_access 命令可导入"""
        from src.apps.command_tool.management.commands.export_legacy_node_access import Command
        assert Command.help

    def test_import_node_access_v1_importable(self):
        """import_node_access_v1 命令可导入"""
        from src.apps.command_tool.management.commands.import_node_access_v1 import Command
        assert Command.help

    def test_verify_node_access_migration_importable(self):
        """verify_node_access_migration 命令可导入"""
        from src.apps.command_tool.management.commands.verify_node_access_migration import Command
        assert Command.help

    def test_install_command_importable(self):
        """install 安装命令可导入"""
        from src.apps.command_tool.management.commands.install import Command
        assert Command.help

    def test_system_sync_service_importable(self):
        """系统启动同步服务可导入"""
        from src.apps.install.services.system_sync import sync_system_state
        assert callable(sync_system_state)

    def test_reset_admin_importable(self):
        """resetAdmin 命令可导入"""
        from src.apps.command_tool.management.commands.resetAdmin import Command
        assert Command.help
