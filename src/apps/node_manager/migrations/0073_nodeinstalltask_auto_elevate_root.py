from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("node_manager", "0072_terminal_close_audit_written_state"),
    ]

    operations = [
        migrations.AddField(
            model_name="nodeinstalltask",
            name="auto_elevate_root",
            field=models.BooleanField(default=False, verbose_name="自动提权到 root 安装"),
        ),
    ]
