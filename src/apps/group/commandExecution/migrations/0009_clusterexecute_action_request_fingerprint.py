"""为集群执行记录增加集群动作请求指纹字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """集群动作请求指纹迁移。"""

    dependencies = [
        ("commandExecution", "0008_cluster_execute_target_node_uuids"),
    ]

    operations = [
        migrations.AddField(
            model_name="clusterexecute",
            name="action_request_fingerprint",
            field=models.CharField(
                blank=True,
                default="",
                max_length=64,
                verbose_name="集群动作请求指纹",
            ),
        ),
    ]
