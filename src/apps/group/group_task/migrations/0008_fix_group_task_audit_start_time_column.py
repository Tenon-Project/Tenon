"""修正 GroupTaskAudit.start_time 列定义（显式列名与自动时间）。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """规范 start_time 字段为 auto_now_add 并固定物理列名。"""

    dependencies = [
        ("group_task", "0007_restore_grouptask_skip_if_running"),
    ]

    operations = [
        migrations.AlterField(
            model_name="group_task_audit",
            name="start_time",
            field=models.DateTimeField(auto_now_add=True, db_column="start_time", verbose_name="开始时间"),
        ),
    ]
