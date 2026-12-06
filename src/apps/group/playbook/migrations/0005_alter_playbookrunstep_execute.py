from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):

    dependencies = [
        ("commandExecution", "0006_rename_cluster_execute_models"),
        ("playbook", "0004_readd_playbook_audit_level"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[],
            state_operations=[
                migrations.AlterField(
                    model_name="playbookrunstep",
                    name="execute",
                    field=models.ForeignKey(
                        blank=True,
                        help_text="关联的集群执行记录",
                        null=True,
                        on_delete=django.db.models.deletion.SET_NULL,
                        related_name="playbook_step_runs",
                        to="commandExecution.clusterexecute",
                    ),
                ),
            ],
        ),
    ]
