"""创建插件开发 Trace 会话、用户偏好、安装快照、构建产物与生命周期执行模型。"""
import uuid

from django.db import migrations, models
import django.db.models.deletion


class Migration(migrations.Migration):
    """插件开发与生命周期模型迁移。"""

    dependencies = [
        ("plugin", "0020_alter_pluginsettingdefinition_key"),
        ("user_manager", "0005_user_nullable_identity_constraints"),
    ]

    operations = [
        migrations.CreateModel(
            name="PluginDevTraceSession",
            fields=[
                ("session_id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False, verbose_name="Trace Session ID")),
                ("status", models.CharField(choices=[("active", "活跃"), ("closed", "已关闭"), ("expired", "已过期"), ("buffer_lost", "缓冲丢失")], default="active", max_length=20, verbose_name="状态")),
                ("scopes", models.JSONField(blank=True, default=list, verbose_name="调试范围")),
                ("redaction_level", models.CharField(choices=[("standard", "标准脱敏"), ("strict", "严格脱敏")], default="strict", max_length=20, verbose_name="脱敏级别")),
                ("expires_at", models.DateTimeField(verbose_name="过期时间")),
                ("closed_at", models.DateTimeField(blank=True, null=True, verbose_name="关闭时间")),
                ("idempotency_key", models.CharField(blank=True, default="", max_length=128, verbose_name="幂等键")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("updated_at", models.DateTimeField(auto_now=True, verbose_name="更新时间")),
                ("actor", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="plugin_dev_trace_sessions", to="user_manager.user")),
                ("plugin", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="dev_trace_sessions", to="plugin.plugin")),
            ],
            options={
                "db_table": "plugin_dev_trace_session",
                "db_table_comment": "插件开发调试 Trace 会话",
            },
        ),
        migrations.CreateModel(
            name="PluginUserPreference",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("namespace", models.CharField(default="default", max_length=120, verbose_name="命名空间")),
                ("key", models.CharField(max_length=160, verbose_name="键")),
                ("value", models.JSONField(blank=True, default=dict, verbose_name="值")),
                ("version", models.PositiveIntegerField(default=1, verbose_name="版本")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("updated_at", models.DateTimeField(auto_now=True, verbose_name="更新时间")),
                ("plugin", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="user_preferences", to="plugin.plugin")),
                ("user", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="plugin_preferences", to="user_manager.user")),
            ],
            options={
                "db_table": "plugin_user_preference",
                "db_table_comment": "插件用户偏好",
            },
        ),
        migrations.CreateModel(
            name="PluginInstallSnapshot",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("version", models.CharField(max_length=80, verbose_name="版本号")),
                ("manifest", models.JSONField(blank=True, default=dict, verbose_name="插件清单")),
                ("permissions", models.JSONField(blank=True, default=list, verbose_name="权限快照")),
                ("frontend_assets", models.JSONField(blank=True, default=dict, verbose_name="前端资源摘要")),
                ("package_hash", models.CharField(blank=True, default="", max_length=128, verbose_name="插件包 SHA-256")),
                ("schema_version", models.PositiveIntegerField(default=0, verbose_name="Schema版本")),
                ("rollback_path", models.CharField(blank=True, default="", max_length=500, verbose_name="回滚路径")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("plugin", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="install_snapshots", to="plugin.plugin")),
            ],
            options={
                "db_table": "plugin_install_snapshot",
                "db_table_comment": "插件安装回滚快照",
            },
        ),
        migrations.CreateModel(
            name="PluginBuildArtifact",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("package_hash", models.CharField(max_length=128, verbose_name="插件包 SHA-256")),
                ("signature_verified", models.BooleanField(default=False, verbose_name="签名已验证")),
                ("sbom", models.JSONField(blank=True, default=dict, verbose_name="SBOM摘要")),
                ("build_metadata", models.JSONField(blank=True, default=dict, verbose_name="构建元数据")),
                ("source_map_index", models.JSONField(blank=True, default=dict, verbose_name="Source Map索引")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("plugin", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="build_artifacts", to="plugin.plugin")),
            ],
            options={
                "db_table": "plugin_build_artifact",
                "db_table_comment": "插件构建产物元数据",
            },
        ),
        migrations.CreateModel(
            name="PluginLifecycleRun",
            fields=[
                ("id", models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ("lifecycle", models.CharField(max_length=40, verbose_name="生命周期")),
                ("status", models.CharField(choices=[("pending", "待执行"), ("running", "执行中"), ("succeeded", "成功"), ("failed", "失败"), ("rolled_back", "已回滚")], default="pending", max_length=20, verbose_name="状态")),
                ("idempotency_key", models.CharField(blank=True, default="", max_length=128, verbose_name="幂等键")),
                ("started_at", models.DateTimeField(blank=True, null=True, verbose_name="开始时间")),
                ("finished_at", models.DateTimeField(blank=True, null=True, verbose_name="完成时间")),
                ("error_message", models.TextField(blank=True, default="", verbose_name="错误信息")),
                ("rollback_result", models.JSONField(blank=True, default=dict, verbose_name="回滚结果")),
                ("metadata", models.JSONField(blank=True, default=dict, verbose_name="元数据")),
                ("created_at", models.DateTimeField(auto_now_add=True, verbose_name="创建时间")),
                ("updated_at", models.DateTimeField(auto_now=True, verbose_name="更新时间")),
                ("plugin", models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name="lifecycle_runs", to="plugin.plugin")),
            ],
            options={
                "db_table": "plugin_lifecycle_run",
                "db_table_comment": "插件生命周期执行记录",
            },
        ),
        migrations.AddConstraint(
            model_name="plugindevtracesession",
            constraint=models.UniqueConstraint(condition=~models.Q(idempotency_key=""), fields=("plugin", "actor", "idempotency_key"), name="uniq_plugin_trace_idempotency"),
        ),
        migrations.AddIndex(
            model_name="plugindevtracesession",
            index=models.Index(fields=["plugin", "status"], name="plugin_trace_status_idx"),
        ),
        migrations.AddIndex(
            model_name="plugindevtracesession",
            index=models.Index(fields=["actor", "status"], name="plugin_trace_actor_idx"),
        ),
        migrations.AddIndex(
            model_name="plugindevtracesession",
            index=models.Index(fields=["expires_at"], name="plugin_trace_expires_idx"),
        ),
        migrations.AddConstraint(
            model_name="pluginuserpreference",
            constraint=models.UniqueConstraint(fields=("plugin", "user", "namespace", "key"), name="uniq_plugin_user_preference"),
        ),
        migrations.AddIndex(
            model_name="pluginuserpreference",
            index=models.Index(fields=["plugin", "user", "namespace"], name="plugin_pref_user_ns_idx"),
        ),
        migrations.AddIndex(
            model_name="pluginuserpreference",
            index=models.Index(fields=["updated_at"], name="plugin_pref_updated_idx"),
        ),
        migrations.AddIndex(
            model_name="plugininstallsnapshot",
            index=models.Index(fields=["plugin", "created_at"], name="plugin_snapshot_created_idx"),
        ),
        migrations.AddConstraint(
            model_name="pluginbuildartifact",
            constraint=models.UniqueConstraint(fields=("plugin", "package_hash"), name="uniq_plugin_build_artifact_hash"),
        ),
        migrations.AddIndex(
            model_name="pluginlifecyclerun",
            index=models.Index(fields=["plugin", "lifecycle", "status"], name="plugin_lifecycle_status_idx"),
        ),
        migrations.AddIndex(
            model_name="pluginlifecyclerun",
            index=models.Index(fields=["created_at"], name="plugin_lifecycle_created_idx"),
        ),
    ]
