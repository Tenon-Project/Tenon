"""把历史 ``agent_approval`` 行归档到 Guard 只读归档表。

Agent 运行时仍保留 ``agent_approval`` 作为工具审批的执行投影，但旧审批
模型不再承担授权决策；迁移只是把迁移时点的全部行复制到
``guard_archive_legacy``，供审计与回滚查阅。重复执行幂等。
"""
from __future__ import annotations

from django.db import migrations


def archive_agent_approvals(apps, schema_editor) -> None:
    """复制全部 AgentApproval 行到归档表（按来源+主键去重）。"""
    AgentApproval = apps.get_model("agent", "AgentApproval")
    GuardArchive = apps.get_model("core_guard", "GuardArchiveLegacy")
    archived = set(
        GuardArchive.objects.filter(source_table="agent_approval").values_list(
            "source_id", flat=True
        )
    )
    for row in AgentApproval.objects.all().iterator(chunk_size=500):
        source_id = str(row.pk)
        if source_id in archived:
            continue
        GuardArchive.objects.create(
            source_table="agent_approval",
            source_id=source_id,
            payload={
                "id": row.pk,
                "tool_call_id": row.tool_call_id,
                "run_id": row.run_id,
                "session_id": row.session_id,
                "approver_user_id": row.approver_id,
                "status": row.status,
                "otp_verified": bool(row.otp_verified),
                "reason": row.reason,
                "metadata": dict(row.metadata or {}),
                "version": row.version,
                "idempotency_key": row.idempotency_key,
                "decision_at": row.decision_at.isoformat() if row.decision_at else None,
                "created_at": row.created_at.isoformat() if row.created_at else None,
            },
            note="agent_approval 存量归档",
        )


class Migration(migrations.Migration):
    """AgentApproval 存量归档。"""

    dependencies = [
        ("core_guard", "0006_drop_legacy_approval_tables"),
        ("agent", "0022_alter_agentrolepermission_role"),
    ]

    operations = [
        migrations.RunPython(archive_agent_approvals, migrations.RunPython.noop),
    ]
