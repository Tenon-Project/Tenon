"""创建插件源码变更授权模型 PluginSourceMutationGrant。"""
from django.db import migrations, models


class Migration(migrations.Migration):
    """插件源码变更授权模型迁移。"""

    dependencies = [("plugin", "0032_dedicated_queue_grant")]
    operations = [
        migrations.CreateModel(
            name="PluginSourceMutationGrant",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("owner_plugin_id", models.CharField(max_length=100)),
                ("operation", models.CharField(max_length=40, choices=[
                    ("edit_text", "Edit existing text file"), ("add_files", "Add new files")])),
            ],
            options={"db_table": "plugin_source_mutation_grant", "constraints": [
                models.UniqueConstraint(fields=("owner_plugin_id", "operation"),
                                        name="plugin_source_mutation_grant_uniq"),
                models.CheckConstraint(condition=models.Q(operation__in=("edit_text", "add_files")),
                                       name="plugin_source_mutation_grant_op"),
            ]},
        ),
    ]
