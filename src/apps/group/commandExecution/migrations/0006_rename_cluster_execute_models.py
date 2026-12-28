"""重命名集群执行模型并迁移到 commandExecution 表名（仅状态层）。"""
from django.db import migrations


class Migration(migrations.Migration):
    """状态层重命名模型与表名，数据库结构不变。"""

    dependencies = [
        ("commandExecution", "0005_cluster_executeresult_duration_ms_and_more"),
        ("playbook", "0001_initial"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[],
            state_operations=[
                migrations.RenameModel(
                    old_name="Cluster_Execute",
                    new_name="ClusterExecute",
                ),
                migrations.RenameModel(
                    old_name="Cluster_ExecuteResult",
                    new_name="ClusterExecuteResult",
                ),
                migrations.AlterModelTable(
                    name="clusterexecute",
                    table="commandExecution_cluster_execute",
                ),
                migrations.AlterModelTable(
                    name="clusterexecuteresult",
                    table="commandExecution_cluster_executeresult",
                ),
            ],
        ),
    ]
