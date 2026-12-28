"""创建节点诊断任务与诊断产物两张表。"""

import django.db.models.deletion
import uuid
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 NodeDiagnosticJob 与 DiagnosticArtifact 表。"""

    dependencies = [("node_manager", "0022_maintenance_preview_item"), ("user_manager", "0001_initial")]
    operations = [
        migrations.CreateModel(name="NodeDiagnosticJob", fields=[
            ("job_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
            ("request_id", models.UUIDField(unique=True)), ("upload_request_id", models.UUIDField(blank=True, null=True, unique=True)),
            ("idempotency_key", models.CharField(max_length=96)), ("template", models.CharField(max_length=32)),
            ("status", models.CharField(choices=[("pending", "等待采集"), ("collecting", "正在采集"), ("uploading", "正在上传"), ("succeeded", "成功"), ("failed", "失败"), ("expired", "已过期")], default="pending", max_length=16)),
            ("redaction_version", models.CharField(default="v1", max_length=32)), ("failures", models.JSONField(blank=True, default=list)),
            ("error_code", models.CharField(blank=True, default="", max_length=64)), ("error_message", models.CharField(blank=True, default="", max_length=512)),
            ("created_at", models.DateTimeField(auto_now_add=True)), ("started_at", models.DateTimeField(blank=True, null=True)), ("completed_at", models.DateTimeField(blank=True, null=True)), ("expires_at", models.DateTimeField()), ("deleted_at", models.DateTimeField(blank=True, null=True)),
            ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="diagnostic_jobs", to="node_manager.node")),
            ("requested_by", models.ForeignKey(null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="node_diagnostic_jobs", to="user_manager.user")),
        ], options={"db_table": "node_diagnostic_jobs"}),
        migrations.AddConstraint(model_name="nodediagnosticjob", constraint=models.UniqueConstraint(fields=("node", "requested_by", "idempotency_key"), name="uniq_node_diag_job_idem")),
        migrations.CreateModel(name="DiagnosticArtifact", fields=[
            ("artifact_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)), ("object_key", models.CharField(max_length=512, unique=True)),
            ("content_type", models.CharField(default="application/gzip", max_length=128)), ("size_bytes", models.BigIntegerField(default=0)),
            ("checksum_sha256", models.CharField(blank=True, default="", max_length=64)), ("download_count", models.PositiveIntegerField(default=0)), ("created_at", models.DateTimeField(auto_now_add=True)),
            ("job", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE, related_name="artifact", to="node_manager.nodediagnosticjob")),
        ], options={"db_table": "node_diagnostic_artifacts"}),
    ]
