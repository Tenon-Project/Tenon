"""占位迁移：Agent 记忆 Milvus 设置迁往插件（无 schema 变更）。"""

from django.db import migrations


class Migration(migrations.Migration):
    """空操作迁移，仅维持迁移链完整。"""

    dependencies = [
        ('setting', '0007_migrate_approval_ai_openai_settings_to_plugin'),
    ]
    operations = []
