"""迁移：创建网络诊断运行表（NetworkDiagnosticRun）。"""

import django.db.models.deletion
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    """建 node_network_diagnostic_runs 表：诊断类型、目标、幂等约束与索引。"""

    dependencies = [("node_manager", "0019_maintenance_protection_rule"), ("user_manager", "0001_initial")]
    operations = [migrations.CreateModel(name="NetworkDiagnosticRun", fields=[
        ("run_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
        ("request_id", models.UUIDField(unique=True)), ("idempotency_key", models.CharField(max_length=96)), ("kind", models.CharField(max_length=16)), ("target", models.CharField(max_length=253)),
        ("port", models.PositiveIntegerField(default=0)), ("timeout_seconds", models.PositiveSmallIntegerField(default=5)), ("status", models.CharField(choices=[("pending", "等待下发"), ("sent", "已下发"), ("succeeded", "成功"), ("failed", "失败")], default="pending", max_length=16)),
        ("result", models.JSONField(blank=True, default=dict)), ("error_code", models.CharField(blank=True, default="", max_length=64)),
        ("error_message", models.CharField(blank=True, default="", max_length=512)), ("created_at", models.DateTimeField(auto_now_add=True)), ("sent_at", models.DateTimeField(blank=True, null=True)), ("completed_at", models.DateTimeField(blank=True, null=True)),
        ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="network_diagnostic_runs", to="node_manager.node")),
        ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="network_diagnostic_runs", to="user_manager.user")),
    ], options={"db_table": "node_network_diagnostic_runs"}),
    migrations.AddIndex(model_name="networkdiagnosticrun", index=models.Index(fields=["node", "status"], name="node_network_diag_status_idx")),
    migrations.AddConstraint(model_name="networkdiagnosticrun", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_network_diag_idem"))]
