from django.db import migrations


class Migration(migrations.Migration):
    """合并节点用户管理与存储预留迁移。"""

    dependencies = [
        ("node_manager", "0068_nodestoragereservation_original_owner_ref"),
        ("node_manager", "0068_nodesystemuseroperation"),
    ]

    operations = []
