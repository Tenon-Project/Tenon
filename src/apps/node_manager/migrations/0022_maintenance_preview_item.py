"""创建维护预览项模型及唯一约束。"""
import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 MaintenancePreviewItem 与 uniq_maint_preview_item 约束。"""

    dependencies = [("node_manager", "0021_maintenance_hook_run")]
    operations = [migrations.CreateModel(name="MaintenancePreviewItem", fields=[
        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
        ("resource_type", models.CharField(max_length=32)), ("resource_id", models.CharField(max_length=256)),
        ("size_bytes", models.BigIntegerField(default=0)), ("reclaimable_bytes", models.BigIntegerField(default=0)),
        ("labels", models.JSONField(blank=True, default=dict)), ("resource_snapshot", models.JSONField(blank=True, default=dict)),
        ("protected", models.BooleanField(default=False)), ("protection_reason", models.CharField(blank=True, default="", max_length=64)),
        ("selectable", models.BooleanField(default=True)),
        ("preview", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="items", to="node_manager.nodemaintenancepreview")),
    ], options={"db_table": "node_maintenance_preview_items"}), migrations.AddConstraint(model_name="maintenancepreviewitem", constraint=models.UniqueConstraint(fields=("preview", "resource_type", "resource_id"), name="uniq_maint_preview_item"))]
