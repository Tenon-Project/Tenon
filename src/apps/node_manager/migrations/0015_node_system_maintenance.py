"""创建节点系统资料、系统维护操作与维护日志模型，并添加幂等与活动操作唯一约束。"""
import uuid

from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """节点系统维护模型迁移。"""

    dependencies = [
        ("node_manager", "0014_expand_node_base_info_text_fields"),
        ("node_manager", "0014_node_system_operations"),
        ("user_manager", "0001_initial"),
    ]

    operations = [
        migrations.CreateModel(
            name="NodeSystemProfile",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("os_family", models.CharField(default="unknown", max_length=32)), ("product_name", models.CharField(default="", max_length=256)),
                ("version", models.CharField(default="", max_length=256)), ("build_version", models.CharField(default="", max_length=256)),
                ("architecture", models.CharField(default="", max_length=64)), ("linux_id", models.CharField(default="", max_length=64)),
                ("id_like", models.JSONField(blank=True, default=list)), ("version_id", models.CharField(default="", max_length=64)),
                ("version_codename", models.CharField(default="", max_length=128)), ("pretty_name", models.CharField(default="", max_length=256)),
                ("init_system", models.CharField(default="", max_length=32)), ("package_manager", models.CharField(default="", max_length=32)),
                ("execution_identity", models.CharField(default="", max_length=256)), ("elevated", models.BooleanField(default=False)),
                ("supports_sudo", models.BooleanField(default=False)), ("capabilities", models.JSONField(blank=True, default=list)),
                ("support_state", models.CharField(default="unrecognized", max_length=32)), ("reboot_required", models.BooleanField(default=False)),
                ("detected_at", models.DateTimeField(auto_now=True)),
                ("node", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="system_profile", to="node_manager.node")),
            ], options={"db_table": "node_system_profiles", "db_table_comment": "节点系统资料和维护能力"},
        ),
        migrations.CreateModel(
            name="NodeMaintenanceOperation",
            fields=[
                ("operation_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("operation", models.CharField(max_length=48)), ("packages", models.JSONField(blank=True, default=list)),
                ("query", models.CharField(blank=True, default="", max_length=128)), ("package_kind", models.CharField(default="formula", max_length=16)),
                ("mutates_package_state", models.BooleanField(default=False)), ("idempotency_key", models.CharField(max_length=96)),
                ("risk_level", models.CharField(max_length=16)), ("status", models.CharField(choices=[("pending", "等待下发"), ("prechecking", "正在预检"), ("waiting_confirmation", "等待确认"), ("waiting_approval", "等待审批"), ("running", "正在执行"), ("succeeded", "执行成功"), ("partially_succeeded", "部分成功"), ("reboot_required", "需要重启"), ("failed", "执行失败"), ("cancelled", "已取消")], default="pending", max_length=32)),
                ("profile_snapshot", models.JSONField(blank=True, default=dict)), ("preflight", models.JSONField(blank=True, default=dict)),
                ("progress", models.JSONField(blank=True, default=dict)), ("result", models.JSONField(blank=True, default=dict)),
                ("confirmation_hash", models.CharField(blank=True, default="", max_length=128)), ("confirmation_expires_at", models.DateTimeField(blank=True, null=True)),
                ("confirmation_used_at", models.DateTimeField(blank=True, null=True)), ("approval_request_id", models.UUIDField(blank=True, null=True)),
                ("submitted_at", models.DateTimeField(auto_now_add=True)), ("started_at", models.DateTimeField(blank=True, null=True)),
                ("completed_at", models.DateTimeField(blank=True, null=True)), ("deadline_at", models.DateTimeField(blank=True, null=True)),
                ("error_code", models.CharField(blank=True, default="", max_length=64)), ("error_message", models.CharField(blank=True, default="", max_length=1024)),
                ("reboot_required", models.BooleanField(default=False)),
                ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="maintenance_operations", to="node_manager.node")),
                ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="node_maintenance_operations", to="user_manager.user")),
            ], options={"db_table": "node_maintenance_operations"},
        ),
        migrations.CreateModel(
            name="NodeMaintenanceLog",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("sequence", models.PositiveIntegerField()), ("stream", models.CharField(max_length=16)),
                ("content", models.TextField()), ("created_at", models.DateTimeField(auto_now_add=True)),
                ("operation", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="logs", to="node_manager.nodemaintenanceoperation")),
            ], options={"db_table": "node_maintenance_logs"},
        ),
        migrations.AddIndex(model_name="nodemaintenanceoperation", index=models.Index(fields=["node", "status"], name="node_maint_node_status_idx")),
        migrations.AddConstraint(model_name="nodemaintenanceoperation", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_maint_idempotency")),
        migrations.AddConstraint(model_name="nodemaintenanceoperation", constraint=models.UniqueConstraint(condition=models.Q(("mutates_package_state", True), ("status__in", ["pending", "prechecking", "waiting_confirmation", "waiting_approval", "running"])), fields=("node",), name="uniq_active_node_maintenance")),
        migrations.AddConstraint(model_name="nodemaintenancelog", constraint=models.UniqueConstraint(fields=("operation", "sequence"), name="uniq_node_maint_log_sequence")),
    ]
