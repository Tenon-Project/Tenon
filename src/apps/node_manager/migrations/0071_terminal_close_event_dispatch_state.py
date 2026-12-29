"""为终端记录增加关闭事件派发认领与派发时间字段。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """为 NodeTerminalRecord 增加关闭事件派发状态字段。"""

    dependencies = [
        ("node_manager", "0070_nodecertificateauthority_nodebootstraptoken_and_more"),
    ]

    operations = [
        migrations.AddField(
            model_name="node_terminalrecord",
            name="close_event_dispatch_claimed_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
        migrations.AddField(
            model_name="node_terminalrecord",
            name="close_event_dispatched_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
