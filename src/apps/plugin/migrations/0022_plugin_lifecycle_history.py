"""创建插件生命周期历史归档表。"""

import uuid

from django.db import migrations, models


class Migration(migrations.Migration):
    """创建 PluginLifecycleHistory 表及查询索引。"""

    dependencies = [
        ("plugin", "0021_devtools_preferences_lifecycle"),
    ]

    operations = [
        migrations.CreateModel(
            name="PluginLifecycleHistory",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("run_id", models.UUIDField(blank=True, null=True, verbose_name="生命周期执行ID")),
                ("plugin_uuid", models.UUIDField(blank=True, null=True, verbose_name="插件UUID")),
                ("plugin_name", models.CharField(max_length=100, verbose_name="插件名称")),
                ("plugin_version", models.CharField(blank=True, default="", max_length=80, verbose_name="插件版本")),
                ("lifecycle", models.CharField(max_length=40, verbose_name="生命周期")),
                ("status", models.CharField(choices=[("pending", "待执行"), ("running", "执行中"), ("succeeded", "成功"), ("failed", "失败"), ("rolled_back", "已回滚")], default="pending", max_length=20, verbose_name="状态")),
                ("idempotency_key", models.CharField(blank=True, default="", max_length=128, verbose_name="幂等键")),
                ("started_at", models.DateTimeField(blank=True, null=True, verbose_name="开始时间")),
                ("finished_at", models.DateTimeField(blank=True, null=True, verbose_name="完成时间")),
                ("error_message", models.TextField(blank=True, default="", verbose_name="错误信息")),
                ("rollback_result", models.JSONField(blank=True, default=dict, verbose_name="回滚结果")),
                ("metadata", models.JSONField(blank=True, default=dict, verbose_name="元数据")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
            ],
            options={
                "db_table": "plugin_lifecycle_history",
                "db_table_comment": "插件生命周期历史归档",
            },
        ),
        migrations.AddIndex(
            model_name="pluginlifecyclehistory",
            index=models.Index(fields=["plugin_name", "lifecycle", "status"], name="plugin_lifecycle_hist_idx"),
        ),
        migrations.AddIndex(
            model_name="pluginlifecyclehistory",
            index=models.Index(fields=["created_at"], name="plugin_life_hist_cr_idx"),
        ),
    ]
