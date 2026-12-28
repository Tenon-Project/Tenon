"""为终端记录补充关闭审计已落盘时间戳。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """node_terminalrecord 增加 close_audit_written_at 字段。"""

    dependencies = [
        ("node_manager", "0071_terminal_close_event_dispatch_state"),
    ]

    operations = [
        migrations.AddField(
            model_name="node_terminalrecord",
            name="close_audit_written_at",
            field=models.DateTimeField(blank=True, null=True),
        ),
    ]
