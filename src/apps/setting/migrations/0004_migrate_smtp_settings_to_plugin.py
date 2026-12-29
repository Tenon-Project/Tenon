"""SMTP 设置迁移至插件：占位迁移，无 schema 操作。"""
from django.db import migrations


class Migration(migrations.Migration):
    """占位迁移：SMTP 设置已迁往插件侧，本迁移无 schema 操作。"""

    dependencies = [
        ('setting', '0003_rename_force_two_factor_setting'),
    ]
    operations = []
