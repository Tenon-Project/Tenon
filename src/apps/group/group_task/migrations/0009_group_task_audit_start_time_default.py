import django.utils.timezone
from django.db import migrations, models


class Migration(migrations.Migration):
    """为定时任务审计的开始时间字段设置默认值。"""

    dependencies = [
        ("group_task", "0008_fix_group_task_audit_start_time_column"),
    ]

    operations = [
        migrations.AlterField(
            model_name="group_task_audit",
            name="start_time",
            field=models.DateTimeField(
                db_column="start_time",
                default=django.utils.timezone.now,
                verbose_name="开始时间",
            ),
        ),
    ]
