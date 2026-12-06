"""删除已退役的旧审批表。

0005 已把存量数据迁移到 Guard；本迁移删除旧表并从迁移状态移除影子模型。
反向迁移会重建旧表结构，并从 ``guard_archive_legacy`` 回填归档行，保证可
单独回滚到删除前状态。
"""
from __future__ import annotations

from django.db import migrations


def drop_legacy_tables(apps, schema_editor) -> None:
    """删除旧审批表。"""
    schema_editor.execute("DROP TABLE IF EXISTS core_approval_reviewer")
    schema_editor.execute("DROP TABLE IF EXISTS core_approval_request")


def restore_legacy_tables(apps, schema_editor) -> None:
    """重建旧审批表并从归档回填。"""
    from django.utils.dateparse import parse_datetime

    from src.apps.core.guard.legacy_models import (
        LegacyApprovalRequest,
        LegacyApprovalReviewer,
    )

    schema_editor.create_model(LegacyApprovalRequest)
    schema_editor.create_model(LegacyApprovalReviewer)
    archive_model = apps.get_model("core_guard", "GuardArchiveLegacy")
    for archived in archive_model.objects.filter(source_table="core_approval_request"):
        payload = archived.payload if isinstance(archived.payload, dict) else {}
        reviewers = payload.get("reviewers") if isinstance(payload.get("reviewers"), list) else []
        LegacyApprovalRequest.objects.create(
            uuid=payload.get("uuid") or archived.source_id,
            subject_type=str(payload.get("subject_type") or ""),
            subject_id=str(payload.get("subject_id") or ""),
            requester_id=int(payload.get("requester_id") or 0),
            status=str(payload.get("status") or ""),
            reason=str(payload.get("reason") or ""),
            danger_level=int(payload.get("danger_level") or 0),
            required_reviewers=int(payload.get("required_reviewers") or 1),
            self_approval_allowed=bool(payload.get("self_approval_allowed")),
            requires_step_up=bool(payload.get("requires_step_up")),
            ai_risk_score=payload.get("ai_risk_score"),
            ai_explanation=str(payload.get("ai_explanation") or ""),
            ai_risk_categories=str(payload.get("ai_risk_categories") or "[]"),
            detection_source=str(payload.get("detection_source") or "rule"),
            created_at=parse_datetime(str(payload.get("created_at") or "")) or archived.archived_at,
            resolved_at=parse_datetime(str(payload.get("resolved_at") or "")),
            resolved_by_id=payload.get("resolved_by_id"),
            resolution_note=str(payload.get("resolution_note") or ""),
            pending_context=str(payload.get("pending_context") or "{}"),
            execution_task_uuid=str(payload.get("execution_task_uuid") or ""),
            resumed_at=parse_datetime(str(payload.get("resumed_at") or "")),
        )
        for reviewer in reviewers:
            if not isinstance(reviewer, dict):
                continue
            LegacyApprovalReviewer.objects.create(
                request_id=str(payload.get("uuid") or archived.source_id),
                reviewer_id=int(reviewer.get("reviewer_id") or 0),
                approved=reviewer.get("approved"),
                note=str(reviewer.get("note") or ""),
                resolved_at=parse_datetime(str(reviewer.get("resolved_at") or "")),
            )


class Migration(migrations.Migration):
    """旧审批表最终清理。"""

    dependencies = [
        ("core_guard", "0005_legacy_approvals_to_guard"),
    ]

    operations = [
        migrations.SeparateDatabaseAndState(
            database_operations=[
                migrations.RunPython(drop_legacy_tables, restore_legacy_tables),
            ],
            state_operations=[
                migrations.DeleteModel(name="LegacyApprovalReviewer"),
                migrations.DeleteModel(name="LegacyApprovalRequest"),
            ],
        ),
    ]
