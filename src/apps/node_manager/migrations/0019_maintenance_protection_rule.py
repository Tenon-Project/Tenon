import django.db.models.deletion
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建维护保护规则模型及作用域约束。"""

    dependencies = [("node_manager", "0018_node_maintenance_preview")]
    operations = [migrations.CreateModel(name="MaintenanceProtectionRule", fields=[
        ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
        ("scope", models.CharField(choices=[("global", "全局"), ("node", "节点")], default="global", max_length=16)),
        ("resource_type", models.CharField(max_length=32)), ("selector", models.JSONField(default=dict)),
        ("enabled", models.BooleanField(default=True)), ("created_at", models.DateTimeField(auto_now_add=True)),
        ("node", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name="maintenance_protection_rules", to="node_manager.node")),
    ], options={"db_table": "node_maintenance_protection_rules"}), migrations.AddConstraint(model_name="maintenanceprotectionrule", constraint=models.CheckConstraint(condition=models.Q(models.Q(("node__isnull", True), ("scope", "global")), models.Q(("node__isnull", False), ("scope", "node")), _connector="OR"), name="maint_protection_scope_node"))]
