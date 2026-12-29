"""创建插件宿主授权安装记录模型。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 PluginHostGrantInstallation 表。"""

    dependencies = [("plugin", "0035_runtime_package_grant")]
    operations = [
        migrations.CreateModel(
            name="PluginHostGrantInstallation",
            fields=[
                ("installation_id", models.UUIDField(primary_key=True, editable=False, serialize=False)),
                ("policy_sha256", models.CharField(max_length=64)),
                ("release_sha256", models.CharField(max_length=64)),
                ("applied_at", models.DateTimeField(auto_now_add=True)),
            ],
            options={"db_table": "plugin_host_grant_installation"},
        ),
    ]
