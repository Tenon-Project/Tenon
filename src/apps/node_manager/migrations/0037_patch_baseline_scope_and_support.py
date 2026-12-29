from django.db import migrations, models


class Migration(migrations.Migration):
    """为 PatchBaseline 增加适用范围与支持字段：维护宽限期、最低 Agent/内核版本、OS 支持结束日、必需标签与目标组。"""

    dependencies = [("node_manager", "0036_vulnerability_finding_remediation_metadata")]

    operations = [
        migrations.AddField(model_name="patchbaseline", name="maintenance_grace_until", field=models.DateTimeField(blank=True, null=True)),
        migrations.AddField(model_name="patchbaseline", name="minimum_agent_version", field=models.CharField(blank=True, default="", max_length=64)),
        migrations.AddField(model_name="patchbaseline", name="minimum_kernel_version", field=models.CharField(blank=True, default="", max_length=256)),
        migrations.AddField(model_name="patchbaseline", name="os_support_ends_at", field=models.DateField(blank=True, null=True)),
        migrations.AddField(model_name="patchbaseline", name="required_tags", field=models.JSONField(blank=True, default=list)),
        migrations.AddField(model_name="patchbaseline", name="target_group_ids", field=models.JSONField(blank=True, default=list)),
    ]
