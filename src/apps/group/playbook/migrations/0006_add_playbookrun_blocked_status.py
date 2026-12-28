"""为 Playbook 运行状态补充 blocked（等待审批）枚举值。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """playbookrun.status 枚举加入 blocked 状态。"""

    dependencies = [
        ("playbook", "0005_alter_playbookrunstep_execute"),
    ]

    operations = [
        migrations.AlterField(
            model_name="playbookrun",
            name="status",
            field=models.CharField(
                choices=[
                    ("pending", "等待中"),
                    ("running", "执行中"),
                    ("blocked", "等待审批"),
                    ("completed", "已完成"),
                    ("failed", "失败"),
                    ("rolled_back", "已回滚"),
                ],
                default="pending",
                max_length=16,
                verbose_name="运行状态",
            ),
        ),
    ]
