"""创建插件路由执行授权表，登记插件可代执行的路由与权限。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 PluginRouteExecutionGrant 表及组合唯一约束。"""

    dependencies = [("plugin", "0033_source_mutation_grant")]
    operations = [
        migrations.CreateModel(
            name="PluginRouteExecutionGrant",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("owner_plugin_id", models.CharField(max_length=100)),
                ("route_path", models.CharField(max_length=255)),
                ("permission", models.CharField(max_length=180)),
            ],
            options={"db_table": "plugin_route_execution_grant", "constraints": [
                models.UniqueConstraint(fields=("owner_plugin_id", "route_path", "permission"),
                                        name="plugin_route_execution_grant_uniq"),
            ]},
        ),
    ]
