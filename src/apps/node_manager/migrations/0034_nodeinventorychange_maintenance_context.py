"""为节点清单变更增加维护上下文 JSON 字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """为 NodeInventoryChange 增加 maintenance_context 字段。"""

    dependencies = [("node_manager", "0033_node_log_follow_session")]

    operations = [
        migrations.AddField(
            model_name="nodeinventorychange",
            name="maintenance_context",
            field=models.JSONField(blank=True, default=dict),
        ),
    ]
