"""新增节点维护预览表（快照采集与执行状态）。"""
import django.db.models.deletion
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 node_maintenance_previews 表及状态索引。"""

    dependencies = [("node_manager", "0017_node_maintenance_window"), ("user_manager", "0001_initial")]
    operations = [migrations.CreateModel(name="NodeMaintenancePreview", fields=[
        ("preview_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
        ("request_id", models.UUIDField(unique=True)), ("kind", models.CharField(default="docker_space", max_length=32)),
        ("status", models.CharField(choices=[("requested", "正在采集"), ("ready", "可执行"), ("failed", "采集失败"), ("expired", "已过期"), ("executed", "已执行")], default="requested", max_length=16)),
        ("snapshot", models.JSONField(blank=True, default=dict)), ("snapshot_sha256", models.CharField(blank=True, default="", max_length=64)),
        ("created_at", models.DateTimeField(auto_now_add=True)), ("expires_at", models.DateTimeField()), ("error_message", models.CharField(blank=True, default="", max_length=1024)),
        ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="maintenance_previews", to="node_manager.node")),
        ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="maintenance_previews", to="user_manager.user")),
    ], options={"db_table": "node_maintenance_previews"}), migrations.AddIndex(model_name="nodemaintenancepreview", index=models.Index(fields=["node", "status"], name="node_maint_preview_status_idx"))]
