"""标记迁移：审批核心设置迁移至插件（数据迁移已在历史版本完成，本迁移为空操作占位）。"""

from django.db import migrations


class Migration(migrations.Migration):
    """空 operations：保留迁移链顺序，确保 0005 之后的链路完整。"""

    dependencies = [
        ('setting', '0005_migrate_auth_email_code_settings_to_plugin'),
    ]
    operations = []
