from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [("plugin", "0034_route_execution_grant")]
    operations = [
        migrations.CreateModel(
            name="PluginRuntimePackageGrant",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("owner_plugin_id", models.CharField(max_length=100, unique=True)),
            ],
            options={"db_table": "plugin_runtime_package_grant"},
        ),
    ]
