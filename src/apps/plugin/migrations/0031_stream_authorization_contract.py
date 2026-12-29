from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """创建 PluginStreamAuthorizationContract 表：存放插件流授权契约的指纹集合。"""

    dependencies = [("plugin", "0030_guarded_object_storage")]

    operations = [
        migrations.CreateModel(
            name="PluginStreamAuthorizationContract",
            fields=[
                ("plugin", models.OneToOneField(on_delete=django.db.models.deletion.CASCADE,
                    primary_key=True, related_name="stream_authorization_contract",
                    serialize=False, to="plugin.plugin")),
                ("fingerprints", models.JSONField(default=list)),
            ],
            options={"db_table": "plugin_stream_authorization_contract"},
        ),
    ]
