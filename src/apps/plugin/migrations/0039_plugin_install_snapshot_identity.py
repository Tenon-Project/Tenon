from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    dependencies = [("plugin", "0038_gateway_routes")]

    operations = [
        migrations.CreateModel(
            name="PluginInstallSnapshotIdentity",
            fields=[
                ("fingerprint", models.CharField(max_length=64, primary_key=True, serialize=False)),
                ("plugin_id", models.UUIDField()),
                ("created_at", models.DateTimeField()),
                ("rollback_protected", models.BooleanField(default=False)),
                ("snapshot", models.OneToOneField(
                    on_delete=django.db.models.deletion.CASCADE,
                    related_name="content_identity",
                    to="plugin.plugininstallsnapshot",
                )),
            ],
            options={
                "db_table": "plugin_install_snapshot_identity",
                "indexes": [models.Index(
                    fields=["plugin_id", "rollback_protected", "created_at"],
                    name="plugin_snapshot_retention_idx",
                )],
            },
        ),
    ]
