"""旧版权限数据迁移工具的留空包。

旧扁平角色表（``role`` / ``role_permission_assignment`` /
``user_role_assignment``）到 LP 权限模型的迁移已收归
``src.apps.permission_manager.services.legacy_migration``；
``src/apps/command_tool/management/commands/migrate_permissions_to_lp.py``
是该能力的 CLI 入口。本包不再承载任何兼容性导出。
"""
