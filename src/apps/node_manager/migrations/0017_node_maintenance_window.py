"""创建节点维护窗口表，支撑维护请求、审批与排空流程。"""

import django.db.models.deletion
import uuid

from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 NodeMaintenanceWindow 表及幂等 / 活跃窗口唯一约束。"""

    dependencies = [("node_manager", "0016_node_system_management"), ("user_manager", "0001_initial")]

    operations = [
        migrations.CreateModel(
            name="NodeMaintenanceWindow",
            fields=[
                ("window_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("idempotency_key", models.CharField(max_length=96)),
                ("reason", models.CharField(max_length=512)),
                ("status", models.CharField(choices=[("requested", "已请求"), ("prechecking", "正在预检"), ("waiting_approval", "等待审批"), ("draining", "正在排空"), ("active", "维护中"), ("exiting", "正在退出"), ("completed", "已完成"), ("failed", "失败"), ("expired", "已过期")], default="requested", max_length=32)),
                ("task_strategy", models.CharField(choices=[("block_only", "仅阻止新任务"), ("wait", "等待现有任务"), ("drain", "请求排空"), ("pause", "超时后等待人工处理")], default="block_only", max_length=16)),
                ("block_new_tasks", models.BooleanField(default=True)), ("approval_request_id", models.UUIDField(blank=True, null=True)),
                ("drain_status", models.CharField(default="not_requested", max_length=32)),
                ("requested_at", models.DateTimeField(auto_now_add=True)), ("started_at", models.DateTimeField(blank=True, null=True)),
                ("expires_at", models.DateTimeField()), ("completed_at", models.DateTimeField(blank=True, null=True)),
                ("error_code", models.CharField(blank=True, default="", max_length=64)), ("error_message", models.CharField(blank=True, default="", max_length=1024)),
                ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="maintenance_windows", to="node_manager.node")),
                ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="node_maintenance_windows", to="user_manager.user")),
            ], options={"db_table": "node_maintenance_windows"},
        ),
        migrations.AddIndex(model_name="nodemaintenancewindow", index=models.Index(fields=["node", "status"], name="node_maint_window_status_idx")),
        migrations.AddConstraint(model_name="nodemaintenancewindow", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_maint_window_idem")),
        migrations.AddConstraint(model_name="nodemaintenancewindow", constraint=models.UniqueConstraint(condition=models.Q(("status__in", ["requested", "prechecking", "waiting_approval", "draining", "active", "exiting"])), fields=("node",), name="uniq_active_node_maint_window")),
    ]
