"""Agent LLM OpenAI 设置迁移至插件：占位迁移，无 schema 操作。"""
from django.db import migrations


class Migration(migrations.Migration):
    """占位迁移：Agent LLM OpenAI 设置已迁往插件侧，本迁移无 schema 操作。"""

    dependencies = [
        ('setting', '0009_migrate_agent_embedding_openai_settings_to_plugin'),
    ]
    operations = []
