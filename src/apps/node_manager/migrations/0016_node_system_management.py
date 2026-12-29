"""创建节点系统管理画像与操作模型，并建立状态索引与幂等/活跃唯一约束。"""
from django.db import migrations, models
import django.db.models.deletion
import uuid


class Migration(migrations.Migration):
    """创建 NodeSystemManagementProfile / NodeSystemManagementOperation 及配套约束。"""

    dependencies = [("node_manager", "0015_node_system_maintenance"), ("user_manager", "0001_initial")]

    operations = [
        migrations.CreateModel(
            name="NodeSystemManagementProfile",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("platform", models.CharField(default="unknown", max_length=32)), ("version", models.CharField(default="", max_length=128)),
                ("distribution", models.CharField(default="", max_length=128)), ("service_backend", models.CharField(default="", max_length=64)),
                ("firewall_backend", models.CharField(default="", max_length=64)), ("service_operations", models.JSONField(blank=True, default=list)),
                ("firewall_capabilities", models.JSONField(blank=True, default=list)), ("elevated", models.BooleanField(default=False)),
                ("restricted", models.BooleanField(default=False)), ("reasons", models.JSONField(blank=True, default=list)),
                ("raw", models.JSONField(blank=True, default=dict)), ("detected_at", models.DateTimeField(auto_now=True)),
                ("node", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="system_management_profile", to="node_manager.node")),
            ], options={"db_table": "node_system_management_profiles", "db_table_comment": "节点服务和防火墙能力快照"},
        ),
        migrations.CreateModel(
            name="NodeSystemManagementOperation",
            fields=[
                ("operation_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("idempotency_key", models.CharField(max_length=96)), ("domain", models.CharField(max_length=16)), ("operation", models.CharField(max_length=48)),
                ("resource_id", models.CharField(blank=True, default="", max_length=128)), ("request_payload", models.JSONField(default=dict)),
                ("preview", models.JSONField(blank=True, default=dict)), ("result", models.JSONField(blank=True, default=dict)),
                ("risk_connection", models.BooleanField(default=False)), ("approval_request_id", models.UUIDField(blank=True, null=True)),
                ("status", models.CharField(choices=[("pending", "等待下发"), ("waiting_approval", "等待审批"), ("sent", "已下发"), ("succeeded", "执行成功"), ("failed", "执行失败"), ("timeout", "执行超时")], default="pending", max_length=32)),
                ("error_code", models.CharField(blank=True, default="", max_length=64)), ("error_message", models.CharField(blank=True, default="", max_length=1024)),
                ("submitted_at", models.DateTimeField(auto_now_add=True)), ("sent_at", models.DateTimeField(blank=True, null=True)), ("completed_at", models.DateTimeField(blank=True, null=True)), ("deadline_at", models.DateTimeField(blank=True, null=True)),
                ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="system_management_operations", to="node_manager.node")),
                ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="node_system_management_operations", to="user_manager.user")),
            ], options={"db_table": "node_system_management_operations"},
        ),
        migrations.AddIndex(model_name="nodesystemmanagementoperation", index=models.Index(fields=["node", "status"], name="node_sys_mgmt_node_status_idx")),
        migrations.AddConstraint(model_name="nodesystemmanagementoperation", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_sys_mgmt_idempotency")),
        migrations.AddConstraint(model_name="nodesystemmanagementoperation", constraint=models.UniqueConstraint(condition=models.Q(("status__in", ["pending", "waiting_approval", "sent"])), fields=("node",), name="uniq_active_node_sys_mgmt")),
    ]
