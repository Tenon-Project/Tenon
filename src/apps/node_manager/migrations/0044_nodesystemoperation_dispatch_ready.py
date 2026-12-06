from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("node_manager", "0043_diagnostic_upload_cleanup_tombstone")]

    operations = [
        migrations.AddField(
            model_name="nodesystemoperation",
            name="dispatch_ready",
            field=models.BooleanField(default=False, verbose_name="插件工作负载保留完成"),
        ),
    ]
