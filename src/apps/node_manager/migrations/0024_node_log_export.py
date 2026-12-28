"""新增节点日志导出任务表（下发、查询与过期）。"""
import django.db.models.deletion
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 node_log_exports 表与幂等唯一约束。"""

    dependencies = [("node_manager", "0023_node_diagnostic_job"), ("user_manager", "0001_initial")]
    operations = [migrations.CreateModel(name="NodeLogExport", fields=[
        ("export_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)), ("request_id", models.UUIDField(unique=True)), ("idempotency_key", models.CharField(max_length=96)),
        ("source", models.CharField(max_length=16)), ("service_id", models.CharField(blank=True, default="", max_length=128)), ("contains", models.CharField(blank=True, default="", max_length=128)), ("since_minutes", models.PositiveIntegerField(default=60)), ("limit", models.PositiveIntegerField(default=200)),
        ("status", models.CharField(choices=[("pending", "等待下发"), ("running", "正在查询"), ("succeeded", "成功"), ("failed", "失败"), ("expired", "已过期")], default="pending", max_length=16)), ("result", models.JSONField(blank=True, default=dict)), ("error_code", models.CharField(blank=True, default="", max_length=64)), ("error_message", models.CharField(blank=True, default="", max_length=512)), ("created_at", models.DateTimeField(auto_now_add=True)), ("completed_at", models.DateTimeField(blank=True, null=True)), ("expires_at", models.DateTimeField()),
        ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="log_exports", to="node_manager.node")), ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="node_log_exports", to="user_manager.user")),
    ], options={"db_table": "node_log_exports"}), migrations.AddConstraint(model_name="nodelogexport", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_log_export_idem"))]
