"""为节点系统操作记录已释放预留的插件工作负载参与者。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """nodesystemoperation 增加 reservation_released_participants 字段。"""

    dependencies = [("node_manager", "0047_nodesystemoperation_reservation_plan")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_released_participants",
            field=models.JSONField(default=list, verbose_name="插件工作负载已释放参与者"),
        ),
    ]
