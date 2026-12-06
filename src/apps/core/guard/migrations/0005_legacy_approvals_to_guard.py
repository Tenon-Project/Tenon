"""把旧审批数据一次性迁移到 Guard 审批内核。

迁移复用管理命令 ``migrate_legacy_approvals`` 的实现，只注入历史模型，
避免数据迁移依赖未来版本的当前模型。旧表存在但没有数据时是空操作；
旧表不存在时直接跳过，保证空库与全新安装安全。
"""
from __future__ import annotations

import django.db.models.deletion
from django.apps.registry import Apps
from django.db import migrations, models
from django.db.backends.base.schema import BaseDatabaseSchemaEditor


def _model_or_none(apps: Apps, app_label: str, model_name: str) -> type[models.Model] | None:
    """按标签取历史模型；应用迁移状态尚未加载时返回 None。"""
    try:
        return apps.get_model(app_label, model_name)
    except LookupError:
        return None


def migrate_legacy_approvals_forward(
    apps: Apps,
    schema_editor: BaseDatabaseSchemaEditor,
) -> None:
    """执行旧审批到 Guard 的数据迁移。"""
    table_names = set(schema_editor.connection.introspection.table_names())
    if "core_approval_request" not in table_names:
        return
    if "core_approval_reviewer" not in table_names:
        return
    from src.apps.core.guard.management.commands.migrate_legacy_approvals import (
        MigrationModels,
        run_legacy_approval_migration,
    )

    migration_models = MigrationModels(
        approval_request=apps.get_model("core_guard", "LegacyApprovalRequest"),
        approval_reviewer=apps.get_model("core_guard", "LegacyApprovalReviewer"),
        guard_request=apps.get_model("core_guard", "GuardRequest"),
        guard_stage=apps.get_model("core_guard", "GuardStage"),
        guard_vote=apps.get_model("core_guard", "GuardVote"),
        guard_outbox=apps.get_model("core_guard", "GuardOutbox"),
        guard_archive=apps.get_model("core_guard", "GuardArchiveLegacy"),
        node_system_operation=_model_or_none(
            apps, "node_manager", "NodeSystemManagementOperation"
        ),
        node_maintenance_operation=_model_or_none(
            apps, "node_manager", "NodeMaintenanceOperation"
        ),
        maintenance_window=_model_or_none(apps, "node_manager", "NodeMaintenanceWindow"),
        maintenance_preview=_model_or_none(
            apps, "node_manager", "NodeMaintenancePreview"
        ),
        maintenance_preview_item=_model_or_none(
            apps, "node_manager", "MaintenancePreviewItem"
        ),
        cluster_maintenance_run=_model_or_none(
            apps, "node_manager", "ClusterMaintenanceRun"
        ),
        node_storage_operation=_model_or_none(
            apps, "node_manager", "NodeStorageOperation"
        ),
        host_recovery_operation=_model_or_none(
            apps, "runtime", "RuntimeHostRecoveryOperation"
        ),
    )
    run_legacy_approval_migration(models_for_migration=migration_models)


class Migration(migrations.Migration):
    """旧审批迁移数据迁移。"""

    dependencies = [
        ("core_guard", "0004_narrow_admin_guard_grants"),
    ]

    operations = [
        # 旧表由已退役的 core_approval 应用创建。这里以 unmanaged 影子模型把
        # 表结构带入迁移状态，供数据迁移在有存量数据的库上读取；新库没有
        # 旧表时数据迁移直接跳过，不会创建这两张表。
        migrations.CreateModel(
            name="LegacyApprovalRequest",
            fields=[
                ("uuid", models.UUIDField(primary_key=True, serialize=False)),
                ("subject_type", models.CharField(db_index=True, max_length=64)),
                ("subject_id", models.CharField(db_index=True, max_length=255)),
                ("requester_id", models.IntegerField(db_index=True)),
                ("status", models.CharField(db_index=True, max_length=32)),
                ("reason", models.TextField(blank=True, default="")),
                ("danger_level", models.IntegerField(default=0)),
                ("required_reviewers", models.IntegerField(default=1)),
                ("self_approval_allowed", models.BooleanField(default=False)),
                ("requires_step_up", models.BooleanField(default=False)),
                ("ai_risk_score", models.FloatField(blank=True, null=True)),
                ("ai_explanation", models.TextField(blank=True, default="")),
                ("ai_risk_categories", models.TextField(blank=True, default="[]")),
                ("detection_source", models.CharField(default="rule", max_length=32)),
                ("created_at", models.DateTimeField(db_index=True)),
                ("resolved_at", models.DateTimeField(blank=True, null=True)),
                ("resolved_by_id", models.IntegerField(blank=True, null=True)),
                ("resolution_note", models.TextField(blank=True, default="")),
                ("pending_context", models.TextField(blank=True, default="{}")),
                ("execution_task_uuid", models.CharField(blank=True, default="", max_length=64)),
                ("resumed_at", models.DateTimeField(blank=True, null=True)),
            ],
            options={
                "verbose_name": "旧审批请求",
                "verbose_name_plural": "旧审批请求",
                "db_table": "core_approval_request",
                "managed": False,
            },
        ),
        migrations.CreateModel(
            name="LegacyApprovalReviewer",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False)),
                ("reviewer_id", models.IntegerField(db_index=True)),
                ("approved", models.BooleanField(blank=True, null=True)),
                ("note", models.TextField(blank=True, default="")),
                ("resolved_at", models.DateTimeField(blank=True, null=True)),
                (
                    "request",
                    models.ForeignKey(
                        db_column="request_uuid",
                        db_constraint=False,
                        on_delete=django.db.models.deletion.DO_NOTHING,
                        related_name="reviewers",
                        to="core_guard.legacyapprovalrequest",
                        to_field="uuid",
                    ),
                ),
            ],
            options={
                "verbose_name": "旧审批人",
                "verbose_name_plural": "旧审批人",
                "db_table": "core_approval_reviewer",
                "managed": False,
            },
        ),
        migrations.RunPython(
            migrate_legacy_approvals_forward,
            migrations.RunPython.noop,
        ),
    ]
