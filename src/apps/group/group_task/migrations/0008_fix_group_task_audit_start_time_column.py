from django.db import migrations, models


class Migration(migrations.Migration):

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
