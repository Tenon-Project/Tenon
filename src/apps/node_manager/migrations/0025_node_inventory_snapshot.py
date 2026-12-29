import django.db.models.deletion
import uuid
from django.db import migrations, models

class Migration(migrations.Migration):
    """创建节点清单快照与清单变更表：记录节点软硬件清单及字段级变化。"""

    dependencies = [("node_manager", "0024_node_log_export")]
    operations = [
        migrations.CreateModel(name="NodeInventorySnapshot", fields=[
            ("snapshot_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)), ("request_id", models.UUIDField(unique=True)), ("content_sha256", models.CharField(max_length=64)), ("inventory", models.JSONField(default=dict)), ("collected_at", models.DateTimeField(auto_now_add=True)), ("is_current", models.BooleanField(default=True)),
            ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="inventory_snapshots", to="node_manager.node")),
        ], options={"db_table": "node_inventory_snapshots"}), migrations.AddIndex(model_name="nodeinventorysnapshot", index=models.Index(fields=["node", "is_current"], name="node_inventory_current_idx")),
        migrations.CreateModel(name="NodeInventoryChange", fields=[
            ("change_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)), ("field", models.CharField(max_length=128)), ("before", models.JSONField(default=dict)), ("after", models.JSONField(default=dict)), ("severity", models.CharField(default="info", max_length=16)), ("created_at", models.DateTimeField(auto_now_add=True)),
            ("node", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="inventory_changes", to="node_manager.node")), ("snapshot", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="changes", to="node_manager.nodeinventorysnapshot")),
        ], options={"db_table": "node_inventory_changes"}),
    ]
