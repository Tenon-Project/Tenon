"""迁移：集群执行任务增加目标节点 UUID 列表字段。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """AddField：clusterexecute.target_node_uuids JSON 列表。"""

    dependencies = [
        ("commandExecution", "0007_cluster_execute_failed_phase"),
    ]

    operations = [
        migrations.AddField(
            model_name="clusterexecute",
            name="target_node_uuids",
            field=models.JSONField(
                blank=True,
                default=list,
                verbose_name="目标节点UUID列表",
            ),
        ),
    ]