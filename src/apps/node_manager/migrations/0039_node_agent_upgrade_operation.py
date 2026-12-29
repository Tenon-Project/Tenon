"""创建节点 Agent 升级操作模型 NodeAgentUpgradeOperation，并添加幂等与活动操作约束。"""
import uuid

from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """节点 Agent 升级操作模型迁移。"""

    dependencies = [("node_manager", "0038_patch_baseline_prohibited_packages")]

    operations = [
        migrations.CreateModel(
            name="NodeAgentUpgradeOperation",
            fields=[
                ("operation_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("request_id", models.UUIDField(unique=True)), ("idempotency_key", models.CharField(max_length=96)),
                ("target_version", models.CharField(blank=True, default="", max_length=64)), ("payload", models.JSONField(default=dict)),
                ("status", models.CharField(choices=[("pending", "等待下发"), ("sent", "已下发"), ("running", "升级中"), ("succeeded", "成功"), ("failed", "失败"), ("timeout", "超时")], default="pending", max_length=16)),
                ("result", models.JSONField(blank=True, default=dict)), ("deadline_at", models.DateTimeField()),
                ("sent_at", models.DateTimeField(blank=True, null=True)), ("started_at", models.DateTimeField(blank=True, null=True)), ("completed_at", models.DateTimeField(blank=True, null=True)),
                ("error_code", models.CharField(blank=True, default="", max_length=64)), ("error_message", models.CharField(blank=True, default="", max_length=512)), ("created_at", models.DateTimeField(auto_now_add=True)),
                ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="agent_upgrade_operations", to="node_manager.node")),
                ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="agent_upgrade_operations", to="user_manager.user")),
            ], options={"db_table": "node_agent_upgrade_operations"},
        ),
        migrations.AddConstraint(model_name="nodeagentupgradeoperation", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_agent_upgrade_idempotency")),
        migrations.AddConstraint(model_name="nodeagentupgradeoperation", constraint=models.UniqueConstraint(condition=models.Q(("status__in", ["pending", "sent", "running"])), fields=("node",), name="uniq_active_node_agent_upgrade")),
        migrations.AddIndex(model_name="nodeagentupgradeoperation", index=models.Index(fields=("status", "deadline_at"), name="node_agent_upgrade_idx")),
    ]
