from django.db import migrations, models


class Migration(migrations.Migration):
    """为集群执行阶段增加 failed 枚举值。"""

    dependencies = [
        ("commandExecution", "0006_rename_cluster_execute_models"),
    ]

    operations = [
        migrations.AlterField(
            model_name="clusterexecute",
            name="phase",
            field=models.CharField(
                choices=[
                    ("pending", "待执行"),
                    ("canary", "金丝雀"),
                    ("running", "执行中"),
                    ("paused", "已暂停"),
                    ("completed", "已完成"),
                    ("failed", "已失败"),
                    ("aborted", "已中止"),
                ],
                default="pending",
                max_length=16,
                verbose_name="执行阶段",
            ),
        ),
    ]
