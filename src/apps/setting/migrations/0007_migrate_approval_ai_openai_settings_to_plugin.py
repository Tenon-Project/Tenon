"""审批 AI 与 OpenAI 设置迁移至插件的占位迁移（无 schema 变更）。"""
from django.db import migrations


class Migration(migrations.Migration):
    """设置迁移占位迁移。"""

    dependencies = [
        ('setting', '0006_migrate_approval_core_settings_to_plugin'),
    ]
    operations = []
