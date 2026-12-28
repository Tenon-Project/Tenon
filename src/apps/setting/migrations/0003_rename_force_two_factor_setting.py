"""重命名强制双因素设置（占位空操作，历史结构对齐）。"""
from django.db import migrations


class Migration(migrations.Migration):
    """空操作：保留迁移链占位。"""

    dependencies = [
        ('setting', '0002_add_verify_fields'),
    ]
    operations = []
