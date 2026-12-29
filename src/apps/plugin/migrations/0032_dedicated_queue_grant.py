"""迁移：创建插件专属队列授权表（worker/scheduler 队列使用许可）。"""

from django.db import migrations, models


class Migration(migrations.Migration):
    """建 plugin_dedicated_queue_grant：按插件/类型/任务类型的精确唯一授权。"""

    dependencies = [("plugin", "0031_stream_authorization_contract")]
    operations = [
        migrations.CreateModel(
            name="PluginDedicatedQueueGrant",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("owner_plugin_id", models.CharField(max_length=100)),
                ("kind", models.CharField(choices=[("worker", "Worker"), ("scheduler", "Scheduler")], max_length=16)),
                ("queue", models.CharField(max_length=80)),
                ("task_type", models.CharField(max_length=160)),
                ("job_id", models.CharField(blank=True, default="", max_length=160)),
            ],
            options={"db_table": "plugin_dedicated_queue_grant", "constraints": [
                models.UniqueConstraint(fields=("owner_plugin_id", "kind", "job_id", "task_type"),
                                        name="plugin_queue_grant_exact_unique"),
                models.CheckConstraint(condition=(models.Q(kind="worker", job_id="") |
                    (models.Q(kind="scheduler") & ~models.Q(job_id=""))), name="plugin_queue_grant_kind_job"),
            ]},
        ),
    ]
