"""
command_tool app 无自有业务模型。

Django 要求每个已注册 app 必须存在 models.py，即使为空文件。
迁移工具使用的遗留模型定义在 migration_tools/legacy_permissions.py 中（仅用于数据迁移，非活跃 ORM）。
"""
