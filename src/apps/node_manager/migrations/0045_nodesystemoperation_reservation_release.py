"""为节点系统操作增加插件工作负载保留释放状态字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """节点系统操作保留释放迁移。"""

    dependencies = [("node_manager", "0044_nodesystemoperation_dispatch_ready")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_release_pending",
            field=models.BooleanField(default=False, verbose_name="插件工作负载保留待释放"),
        ),
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_released_at",
            field=models.DateTimeField(blank=True, null=True, verbose_name="插件工作负载保留释放时间"),
        ),
        migrations.AddField(
            model_name="nodesystemoperation",
            name="reservation_release_error",
            field=models.CharField(blank=True, default="", max_length=1024, verbose_name="插件工作负载保留释放错误"),
        ),
    ]
