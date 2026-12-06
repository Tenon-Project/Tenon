"""Agent 工具调用的 Guard 处理函数。"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    ConfirmStrength,
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    InvalidationVerdict,
    PreviewBundle,
    Risk,
    RiskPolicy,
    ScopeRef,
    Summary,
    TerminalContext,
)


@dataclass(frozen=True)
class AgentToolCallPayload:
    """Agent 工具调用审批 payload。"""

    approval_id: int
    run_id: int
    session_id: int
    tool_name: str
    risk_level: str
    requires_step_up: bool = False
    args_digest: str = ""


class AgentToolCallGuard:
    """AI Agent 工具调用受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """Agent 会话属于系统范围。"""
        return ScopeRef(kind="system", id="agent")

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示工具名称与风险等级。"""
        return PreviewBundle(
            blocks=(
                Summary(
                    text=(
                        f"Agent 工具 {payload.get('tool_name')} "
                        f"（risk={payload.get('risk_level')}）"
                    )
                ),
            )
        )

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"Agent 工具调用：{payload.get('tool_name')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """Guard 通过后批准 AgentApproval 并恢复运行。"""
        import asyncio

        from src.apps.agent import repositories as repo
        from src.apps.agent.models import AgentApproval, ApprovalStatus
        from src.apps.agent.services.approval_resume import resume_after_approval

        approval_id = int(ctx.payload.get("approval_id") or 0)
        approval = AgentApproval.objects.filter(pk=approval_id).first()
        if approval is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "approval_not_found"})
        if str((approval.metadata or {}).get("channel") or "") == "mcp":
            from src.apps.mcp.services.guard_pending import resume_pending_call

            outcome = resume_pending_call(str(ctx.guard_id))
            return ExecuteResult(
                ok=bool(outcome.get("ok")),
                status=str(outcome.get("status") or "failed"),
                detail={"mcp_resume": dict(outcome)},
            )
        if approval.status == ApprovalStatus.APPROVED:
            return ExecuteResult(ok=True, status="already_approved")
        repo.decide_approval(
            approver=approval.approver,
            approval_id=approval_id,
            status=ApprovalStatus.APPROVED,
            otp_verified=bool(ctx.payload.get("requires_step_up")),
            reason="Guard approved",
        )
        from src.apps.agent.services.approvals import broadcast_approval_decision

        broadcast_approval_decision(approval.session_id, approval.pk, ApprovalStatus.APPROVED)
        outcome = asyncio.run(resume_after_approval(approval_id))
        if not outcome.resumed:
            return ExecuteResult(
                ok=False,
                status="failed",
                detail={"error": outcome.reason or "resume_failed"},
            )
        return ExecuteResult(
            ok=True,
            status="succeeded",
            detail={"resumed": True, "approval_id": approval_id},
        )

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """审批已决策时失效。"""
        from src.apps.agent.models import AgentApproval, ApprovalStatus

        approval = AgentApproval.objects.filter(
            pk=int(payload.get("approval_id") or 0),
        ).first()
        if approval is None:
            return InvalidationVerdict(valid=False, reason="approval_not_found")
        if approval.status != ApprovalStatus.PENDING:
            return InvalidationVerdict(valid=False, reason=f"approval_{approval.status}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """Guard 拒绝或取消时拒绝 AgentApproval 并恢复运行。"""
        import asyncio

        from src.apps.agent import repositories as repo
        from src.apps.agent.models import AgentApproval, ApprovalStatus
        from src.apps.agent.services.approval_resume import resume_after_approval

        approval_id = int(ctx.payload.get("approval_id") or 0)
        approval = AgentApproval.objects.filter(pk=approval_id).first()
        if approval is None or approval.status != ApprovalStatus.PENDING:
            return
        if str((approval.metadata or {}).get("channel") or "") == "mcp":
            from src.apps.mcp.services.guard_pending import fail_pending_call

            fail_pending_call(
                str(ctx.guard_id),
                "denied",
                f"Guard {ctx.status}",
            )
        repo.decide_approval(
            approver=approval.approver,
            approval_id=approval_id,
            status=ApprovalStatus.REJECTED,
            reason=f"Guard {ctx.status}",
        )
        from src.apps.agent.models import AgentToolCall, ToolCallStatus

        AgentToolCall.objects.filter(
            pk=approval.tool_call_id,
            status=ToolCallStatus.WAITING_APPROVAL,
        ).update(status=ToolCallStatus.DENIED, error_message=f"Guard {ctx.status}"[:200])
        from src.apps.agent.services.approvals import broadcast_approval_decision

        broadcast_approval_decision(approval.session_id, approval.pk, ApprovalStatus.REJECTED)
        asyncio.run(resume_after_approval(approval_id))

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """Agent 工具调用不可修订。"""
        raise ValueError("Agent 工具调用不支持修订")

    def undo(self, ctx) -> None:
        """Agent 工具调用不支持撤销。"""
        raise ValueError("Agent 工具调用不支持撤销")


def build_agent_tool_call_kind() -> GuardKindSpec:
    """返回 Agent 工具调用的受控操作类型声明。"""
    return GuardKindSpec(
        id="agent.tool.call",
        owner="agent",
        label_key="guard.kinds.agentToolCall",
        payload_schema=AgentToolCallPayload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("tool_name", "args_digest"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        default_policy={
            # Agent 工具调用按会话内确认处理：点击 + 二次验证，不进入团队审批，
            # 避免个人预设下把同一用户的工具调用降级成无负责人审批。
            Risk.HIGH: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.CLICK,
                cooldown_seconds=0,
            ),
        },
        handlers=AgentToolCallGuard,
    )
