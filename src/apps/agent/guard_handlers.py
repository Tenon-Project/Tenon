"""Agent 工具调用的 Guard 处理函数。"""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    ConfirmStrength,
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    PreviewBundle,
    Risk,
    RiskPolicy,
    ScopeRef,
    TerminalContext,
    ToolArgItem,
    ToolArgsBlock,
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
        """安全读取脱敏工具参数与影响说明（绝不泄露原始凭据）。"""
        from src.apps.agent.models import AgentApproval
        from src.apps.agent.security.sanitizer import (
            REDACTED as AGENT_REDACTED,
            is_sensitive_key,
            sanitize_payload,
        )
        from src.apps.core.guard.preview_schema import (
            REDACTED_VALUE,
            is_sensitive_preview_key,
            sanitize_preview_bundle,
        )

        tool_name = str(payload.get("tool_name") or "")
        requires_step_up = bool(payload.get("requires_step_up"))
        approval = None
        raw_approval_id = payload.get("approval_id")
        try:
            if raw_approval_id is not None:
                approval = (
                    AgentApproval.objects.select_related("tool_call")
                    .filter(pk=int(raw_approval_id))
                    .first()
                )
        except (TypeError, ValueError):
            approval = None

        arg_items: list[ToolArgItem] = []
        rationale = ""
        if approval is not None and approval.tool_call is not None:
            tool_call = approval.tool_call
            if tool_call.tool_name:
                tool_name = str(tool_call.tool_name)
            rationale = str(approval.reason or "")
            raw_args = (
                tool_call.args_redacted
                if isinstance(tool_call.args_redacted, Mapping)
                else {}
            )
            for key, value in raw_args.items():
                key_str = str(key)
                if (
                    is_sensitive_preview_key(key_str)
                    or is_sensitive_key(key_str)
                    or value == AGENT_REDACTED
                    or value == REDACTED_VALUE
                ):
                    arg_items.append(
                        ToolArgItem(key=key_str, value=REDACTED_VALUE, redacted=True)
                    )
                else:
                    cleaned = sanitize_payload(value)
                    val_str = (
                        cleaned
                        if isinstance(cleaned, str)
                        else json.dumps(cleaned, ensure_ascii=False, default=str)
                    )
                    arg_items.append(
                        ToolArgItem(key=key_str, value=val_str, redacted=False)
                    )
        else:
            args_digest = str(payload.get("args_digest") or "")
            if args_digest:
                arg_items.append(
                    ToolArgItem(key="args_digest", value=args_digest, redacted=False)
                )

        risk_labels = {
            Risk.NONE: "无风险",
            Risk.LOW: "低风险",
            Risk.MEDIUM: "中风险",
            Risk.HIGH: "高风险",
            Risk.CRITICAL: "极高风险",
        }
        factors: list[ImpactFactor] = [
            ImpactFactor(
                label_key=f"guard.impact.agent_risk.{risk.name.lower()}",
                risk=risk,
                detail=f"工具风险级别：{risk_labels.get(risk, '受控级别')}",
            )
        ]
        if requires_step_up:
            factors.append(
                ImpactFactor(
                    label_key="guard.impact.step_up_required",
                    risk=risk,
                    detail="该操作需要完成二次验证后方可执行",
                )
            )

        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="call_tool",
                object_kind="tool",
                object_label=tool_name or None,
            ),
            blocks=(
                ToolArgsBlock(
                    tool_name=tool_name,
                    tool_title=tool_name,
                    args=tuple(arg_items),
                    rationale=rationale,
                ),
                ImpactBlock(reversible=False, factors=tuple(factors)),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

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
        base_risk=Risk.MEDIUM,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("tool_name", "args_digest"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        default_policy={
            # 普通读/写工具允许会话与 24h 预授权；高危（DANGER）与系统级（SYSTEM）
            # 严禁预授权自动放行，始终走确认并按需叠加二次验证。
            Risk.LOW: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.CLICK,
                cooldown_seconds=0,
                grantable=True,
            ),
            Risk.MEDIUM: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.CLICK,
                cooldown_seconds=0,
                grantable=True,
            ),
            Risk.HIGH: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.CLICK,
                cooldown_seconds=0,
                grantable=False,
            ),
            Risk.CRITICAL: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.CLICK,
                step_up_required=True,
                cooldown_seconds=0,
                grantable=False,
            ),
        },
        handlers=AgentToolCallGuard,
    )
