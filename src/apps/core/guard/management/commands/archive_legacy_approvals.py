"""把旧审批数据归档到 Guard 只读归档表。

旧 ``core_approval_*`` 与 ``agent_approval`` 表在 P4 完成前仍需保留；本命令
先做无损归档，便于审批中心「历史」展示和后续删表。默认只归档，不改旧表。
"""
from __future__ import annotations

from django.core.management.base import BaseCommand
from django.utils import timezone

from src.apps.core.guard.models import GuardArchiveLegacy


class Command(BaseCommand):
    """归档旧审批与 Agent 审批记录。"""

    help = "把旧审批与 Agent 审批记录归档到 guard_archive_legacy"

    def add_arguments(self, parser) -> None:
        """注册 --dry-run 参数（只统计不写入）。"""
        parser.add_argument("--dry-run", action="store_true", help="只统计不写入")

    def handle(self, *args, **options) -> None:
        """依次归档旧审批与 Agent 审批，输出归档统计。"""
        dry_run = bool(options.get("dry_run"))
        archived = 0
        source_counts: dict[str, int] = {}
        try:
            archived += self._archive_core_approval(dry_run, source_counts)
        except Exception as exc:
            self.stderr.write(f"归档旧审批失败，跳过: {exc}")
        try:
            archived += self._archive_agent_approval(dry_run, source_counts)
        except Exception as exc:
            self.stderr.write(f"归档 Agent 审批失败，跳过: {exc}")
        self.stdout.write(
            self.style.SUCCESS(
                f"归档完成：{archived} 条（dry_run={dry_run}）"
            )
        )
        for source, count in sorted(source_counts.items()):
            self.stdout.write(f"  {source}: {count}")

    def _archive_core_approval(self, dry_run: bool, counts: dict[str, int]) -> int:
        """归档 core_approval_request 及其审批人。"""
        from django.db import connection

        if "core_approval_request" not in set(connection.introspection.table_names()):
            return 0
        from src.apps.core.guard.legacy_models import (
            LegacyApprovalRequest,
            LegacyApprovalReviewer,
        )

        total = 0
        for request in LegacyApprovalRequest.objects.all().iterator():
            reviewers = list(
                LegacyApprovalReviewer.objects.filter(request_id=request.uuid).values(
                    "reviewer_id",
                    "approved",
                    "note",
                    "resolved_at",
                )
            )
            payload = {
                "uuid": str(request.uuid),
                "subject_type": request.subject_type,
                "subject_id": request.subject_id,
                "requester_id": request.requester_id,
                "status": request.status,
                "reason": request.reason,
                "danger_level": request.danger_level,
                "required_reviewers": request.required_reviewers,
                "self_approval_allowed": request.self_approval_allowed,
                "requires_step_up": request.requires_step_up,
                "detection_source": request.detection_source,
                "pending_context": request.pending_context,
                "execution_task_uuid": request.execution_task_uuid,
                "created_at": request.created_at.isoformat() if request.created_at else None,
                "resolved_at": request.resolved_at.isoformat() if request.resolved_at else None,
                "resolved_by_id": request.resolved_by_id,
                "resolution_note": request.resolution_note,
                "reviewers": reviewers,
                "archived_at": timezone.now().isoformat(),
            }
            if not dry_run:
                GuardArchiveLegacy.objects.update_or_create(
                    source_table="core_approval_request",
                    source_id=str(request.uuid),
                    defaults={"payload": payload, "note": "legacy approval archive"},
                )
            total += 1
            counts["core_approval_request"] = counts.get("core_approval_request", 0) + 1
        return total

    def _archive_agent_approval(self, dry_run: bool, counts: dict[str, int]) -> int:
        """归档 AgentApproval 及其工具调用快照。"""
        try:
            from src.apps.agent.models import AgentApproval
        except Exception as exc:
            self.stderr.write(f"Agent 审批模型不可用，跳过: {exc}")
            return 0
        total = 0
        for approval in AgentApproval.objects.select_related("tool_call").all().iterator():
            tool_call = approval.tool_call
            payload = {
                "id": approval.id,
                "tool_call_id": approval.tool_call_id,
                "run_id": approval.run_id,
                "session_id": approval.session_id,
                "approver_user_id": approval.approver_id,
                "status": approval.status,
                "decision_at": approval.decision_at.isoformat() if approval.decision_at else None,
                "otp_verified": approval.otp_verified,
                "reason": approval.reason,
                "metadata": approval.metadata,
                "tool_name": tool_call.tool_name if tool_call else "",
                "operation_id": tool_call.operation_id if tool_call else "",
                "args_redacted": tool_call.args_redacted if tool_call else {},
                "risk_level": tool_call.risk_level if tool_call else "",
                "archived_at": timezone.now().isoformat(),
            }
            if not dry_run:
                GuardArchiveLegacy.objects.update_or_create(
                    source_table="agent_approval",
                    source_id=str(approval.id),
                    defaults={"payload": payload, "note": "legacy agent approval archive"},
                )
            total += 1
            counts["agent_approval"] = counts.get("agent_approval", 0) + 1
        return total
