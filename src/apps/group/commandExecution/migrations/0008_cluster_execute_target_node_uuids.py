from django.db import migrations, models


class Migration(migrations.Migration):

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