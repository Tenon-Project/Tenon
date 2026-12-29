"""迁移：节点系统操作增加 dispatch_ready 就绪标志。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """AddField：nodesystemoperation.dispatch_ready 标记插件工作负载保留完成。"""

    dependencies = [("node_manager", "0043_diagnostic_upload_cleanup_tombstone")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="dispatch_ready",
            field=models.BooleanField(default=False, verbose_name="插件工作负载保留完成"),
        ),
    ]
