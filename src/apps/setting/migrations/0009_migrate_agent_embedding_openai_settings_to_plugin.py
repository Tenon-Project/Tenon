"""迁移 agent embedding/openai 设置到插件（占位空操作）。"""
from django.db import migrations


class Migration(migrations.Migration):
    """空操作：保留迁移链占位。"""

    dependencies = [
        ('setting', '0008_migrate_agent_memory_milvus_settings_to_plugin'),
    ]
    operations = []
