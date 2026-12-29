"""创建维护窗口 Hook 运行记录模型 MaintenanceHookRun。"""
import django.db.models.deletion
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    """维护 Hook 运行记录模型迁移。"""

    dependencies = [("node_manager", "0020_network_diagnostic_run")]
    operations = [
        migrations.CreateModel(
            name="MaintenanceHookRun",
            fields=[
                ("hook_run_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("plugin_id", models.CharField(max_length=96)),
                ("hook_name", models.CharField(max_length=64)),
                ("attempt", models.PositiveSmallIntegerField(default=1)),
                ("status", models.CharField(choices=[("running", "运行中"), ("succeeded", "成功"), ("failed", "失败")], default="running", max_length=16)),
                ("request_summary", models.JSONField(blank=True, default=dict)),
                ("result_summary", models.JSONField(blank=True, default=dict)),
                ("error_message", models.CharField(blank=True, default="", max_length=1024)),
                ("started_at", models.DateTimeField(auto_now_add=True)),
                ("completed_at", models.DateTimeField(blank=True, null=True)),
                ("window", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="hook_runs", to="node_manager.nodemaintenancewindow")),
            ],
            options={"db_table": "node_maintenance_hook_runs"},
        ),
        migrations.AddIndex(model_name="maintenancehookrun", index=models.Index(fields=["window", "hook_name", "status"], name="node_maint_hook_run_idx")),
        migrations.AddConstraint(model_name="maintenancehookrun", constraint=models.UniqueConstraint(fields=("window", "plugin_id", "hook_name", "attempt"), name="uniq_node_maintenance_hook_attempt")),
    ]
