"""新增插件开发者工具任务表（校验/测试/分析/画像）。"""
import uuid

from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """创建 plugin_devtools_job 任务表。"""

    dependencies = [
        ("plugin", "0022_plugin_lifecycle_history"),
        ("user_manager", "0005_user_nullable_identity_constraints"),
    ]

    operations = [
        migrations.CreateModel(
            name="PluginDevtoolsJob",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("job_type", models.CharField(choices=[("validate", "校验"), ("test", "测试"), ("analyze", "分析"), ("profile", "性能画像")], max_length=20, verbose_name="任务类型")),
                ("status", models.CharField(choices=[("queued", "排队中"), ("running", "运行中"), ("succeeded", "成功"), ("failed", "失败"), ("cancelled", "已取消")], default="queued", max_length=20, verbose_name="状态")),
                ("plugin_name", models.CharField(blank=True, default="", max_length=100, verbose_name="插件名称")),
                ("idempotency_key", models.CharField(blank=True, default="", max_length=128, verbose_name="幂等键")),
                ("dedupe_key", models.CharField(blank=True, max_length=256, null=True, unique=True, verbose_name="去重键")),
                ("worker_task_id", models.CharField(blank=True, default="", max_length=128, verbose_name="Worker任务ID")),
                ("payload", models.JSONField(blank=True, default=dict, verbose_name="请求载荷")),
                ("result", models.JSONField(blank=True, default=dict, verbose_name="执行结果")),
                ("error_message", models.TextField(blank=True, default="", verbose_name="错误信息")),
                ("started_at", models.DateTimeField(blank=True, null=True, verbose_name="开始时间")),
                ("finished_at", models.DateTimeField(blank=True, null=True, verbose_name="完成时间")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("updated_at", models.DateTimeField(auto_now=True, verbose_name="更新时间")),
                ("actor", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="plugin_devtools_jobs", to="user_manager.user")),
                ("plugin", models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name="devtools_jobs", to="plugin.plugin")),
            ],
            options={
                "db_table": "plugin_devtools_job",
                "db_table_comment": "插件开发者工具任务",
            },
        ),
        migrations.AddIndex(
            model_name="plugindevtoolsjob",
            index=models.Index(fields=["actor", "status", "-created_at"], name="plugin_devjob_actor_idx"),
        ),
        migrations.AddIndex(
            model_name="plugindevtoolsjob",
            index=models.Index(fields=["plugin_name", "job_type", "status"], name="plugin_devjob_type_idx"),
        ),
        migrations.AddIndex(
            model_name="plugindevtoolsjob",
            index=models.Index(fields=["created_at"], name="plugin_devjob_created_idx"),
        ),
    ]
