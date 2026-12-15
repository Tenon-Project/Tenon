"""工具审批的创建与异步恢复。

工具需要审批时（由工具声明 + 档位判定决定，见 `tools/modes.py`——这是
**agent 侧**的决策，不是用户配置）：

1. 创建 `AgentToolCall` + `AgentApproval` 记录（落库，**无过期时间**）
2. 把"待审批"作为工具结果返回给模型 → 本轮正常结束
3. 用户**随时**批准/拒绝（隔天、刷新页面之后都可以）→ 决策落库
4. `services/approval_resume.py` 续跑：把工具真实执行结果喂回模型

为什么没有"内联阻塞等待"的备选路径：无限等待（对齐 coding agent 的权限
确认——它不会因为你去倒杯水就失败）意味着一次等待可能占用一条 LLM 流
几分钟到几天。挂起 + 恢复把等待从"占着运行"变成"落库等决策"，两种时长
下都成立，因此它是唯一架构而不是可选项。

为什么没有 TTL：审批卡就是用户的待办——它一直等到用户决策为止。过期
机制会把"人不在"变成"任务失败"，那是对无限等待的反驳。待审批的清理
只发生在：用户显式决策、拒绝、或会话删除（外键级联）。

委托与审计：与旧内联路径共用同一套 `AgentToolCall` / `AgentApproval`
落库，审计链与幂等键不受影响。
"""
from __future__ import annotations

from dataclasses import dataclass

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentApproval, ApprovalStatus, ToolCallStatus
from src.apps.agent.services import approvals as approval_service
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
from src.util.logger import Log


@dataclass(frozen=True)
class ApprovalOutcome:
    """审批请求的创建结果。

    Attributes
    ----------
    approved:
        是否已批准（创建时恒为 False——批准发生在之后的某个时刻）。
    approval_id:
        审批主键；创建失败时为 None。
    status:
        当前状态（`pending`）。
    reason:
        未批准时的说明。
    """

    approved: bool
    approval_id: int | None
    status: str
    reason: str = ""


def has_approval(
    spec: ToolSpec,
    args: dict,
    context: ToolContext,
) -> bool:
    """判断本次调用是否可以凭会话记忆免审批。

    **高危与系统级操作永不命中**：`DANGER` 与 `SYSTEM` 均不允许通过
    会话记忆豁免。

    Parameters
    ----------
    spec:
        工具声明。
    args:
        本次参数。
    context:
        运行上下文。

    Returns
    -------
    bool
        可以免审批返回 True。
    """
    risk_value = (
        spec.risk_level.value
        if isinstance(spec.risk_level, RiskLevel)
        else str(spec.risk_level)
    )
    if risk_value in {RiskLevel.DANGER.value, RiskLevel.SYSTEM.value}:
        return False
    if not context.user_id:
        return False
    from django.db.models import Q
    from django.utils import timezone
    from src.apps.agent.guard_handlers import build_agent_tool_call_kind
    from src.apps.core.guard.contracts import Risk
    from src.apps.core.guard.models import GuardGrant
    from src.apps.core.guard.services.grants import grant_fingerprint, models_q_expiry

    required_risk = {
        RiskLevel.READ.value: Risk.LOW,
        RiskLevel.WRITE.value: Risk.MEDIUM,
        RiskLevel.DANGER.value: Risk.HIGH,
        RiskLevel.SYSTEM.value: Risk.CRITICAL,
    }.get(risk_value, Risk.HIGH)

    kind = build_agent_tool_call_kind()
    fingerprint = grant_fingerprint(
        kind,
        {"tool_name": spec.name, "args_digest": _args_digest(args)},
    )
    scope_filter = Q(lifetime__in=("until", "forever"))
    if context.session_id:
        scope_filter |= Q(lifetime="session", session_ref=str(context.session_id))
    return (
        GuardGrant.objects.filter(
            kind_id=kind.id,
            grantee_user_id=int(context.user_id),
            revoked_at__isnull=True,
            match_fingerprint=fingerprint,
            max_risk__gte=int(required_risk),
        )
        .filter(scope_filter)
        .filter(models_q_expiry(timezone.now()))
        .exists()
    )


def _sanitize_args(args: dict) -> dict:
    """脱敏工具参数，避免把凭据写进审计。"""
    from src.apps.agent.security.sanitizer import sanitize_payload

    sanitized = sanitize_payload(args)
    return sanitized if isinstance(sanitized, dict) else {}


def _args_digest(args: dict) -> str:
    """参数摘要，用于幂等键。

    用哈希而不是原文：幂等键会进数据库唯一索引，长参数会撑爆列宽，
    且原文可能含敏感值。
    """
    import hashlib
    import json

    payload = json.dumps(args, ensure_ascii=False, sort_keys=True, default=str)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:16]


def create_tool_approval(
    spec: ToolSpec,
    args: dict,
    context: ToolContext,
    *,
    requires_two_factor: bool = False,
    call_id_hint: str = "",
) -> AgentApproval | None:
    """为一次工具调用创建审批记录（无过期时间）。

    Parameters
    ----------
    spec:
        工具声明。
    args:
        已脱敏的参数。
    context:
        运行上下文。
    requires_two_factor:
        是否要求二次验证。
    call_id_hint:
        模型侧调用标识；落进审计行的 `call_id` 列，让消息内联结构与审计
        投影能互相定位（前端审批卡的键也用它）。

    Returns
    -------
    AgentApproval | None
        审批记录；缺少运行上下文无法建记录时返回 None（调用方应拒绝执行）。
    """
    if context.run_id is None:
        # 没有运行上下文就无法把审批挂到具体调用上，审计也会缺链。
        Log.warning(f"[Agent] 工具 {spec.name} 缺少 run_id，无法创建审批")
        return None

    tool_call = repo.create_tool_call(
        context.run_id,
        tool_name=spec.name,
        operation_id=spec.name,
        args_redacted=_sanitize_args(args),
        risk_level=str(spec.risk_level.value),
        # 归属三件套（user/session/call_id）必须在这里落全：漏了它们，
        # 审计页按会话/用户聚合会漏掉系统级工具的全部调用（真机实测：
        # node_reboot 的审计行 user/session 双空，审计页查不到）。
        user_id=int(context.user_id or 0),
        session_id=context.session_id,
        call_id=call_id_hint,
        metadata={"category": spec.category},
        idempotency_key=f"toolcall:{context.run_id}:{spec.name}:{_args_digest(args)}",
    )
    repo.set_tool_call_status(tool_call.pk, status=ToolCallStatus.WAITING_APPROVAL)

    approval = repo.create_approval(
        tool_call_id=tool_call.pk,
        approver=context.user,
        run_id=context.run_id,
        session_id=context.session_id,
        # 不设过期时间：审批卡是用户的待办，一直等到决策为止（对齐
        # coding agent 的权限确认）。刷新/断线不取消它。
        idempotency_key=f"approval:{tool_call.pk}",
        # 前端据此提示"需要二次验证"；AgentApproval 没有专门列，放 metadata。
        metadata={
            "requires_step_up": bool(requires_two_factor),
            "args_digest": _args_digest(args),
        },
    )
    Log.info(
        f"[Agent] 工具审批已创建 tool={spec.name} approval={approval.pk} "
        f"risk={spec.risk_level.value}（无限等待，直到用户决策）"
    )
    return approval


def _record_call_id(approval_id: int, call_id: str) -> None:
    """把模型侧调用标识写进审批元数据。

    Parameters
    ----------
    approval_id:
        审批主键。
    call_id:
        模型侧调用标识。
    """
    approval = AgentApproval.objects.filter(pk=approval_id).only("id", "metadata").first()
    if approval is None:
        return
    metadata = dict(approval.metadata or {})
    metadata["call_id"] = str(call_id)
    AgentApproval.objects.filter(pk=approval_id).update(metadata=metadata)


def _guard_risk_for_tool(risk_level: object):
    """把 Agent 工具风险等级映射到 Guard Risk。"""
    from src.apps.core.guard.contracts import Risk

    raw = risk_level.value if isinstance(risk_level, RiskLevel) else risk_level
    value = str(raw or "").strip().lower()
    if value == RiskLevel.SYSTEM.value:
        return Risk.CRITICAL
    if value == RiskLevel.DANGER.value:
        return Risk.HIGH
    if value == RiskLevel.WRITE.value:
        return Risk.MEDIUM
    if value == RiskLevel.READ.value:
        return Risk.LOW
    return Risk.HIGH


def _submit_guard_approval(approval: AgentApproval, spec: ToolSpec, context: ToolContext):
    """把工具审批提交给 Guard 异步审批/确认。"""
    from src.apps.core.guard.contracts import (
        ActorKind,
        GuardActor,
        GuardIntent,
        ScopeRef,
    )
    from src.apps.core.guard.services.entry import GuardEntry

    return GuardEntry().submit(
        GuardIntent(
            kind_id="agent.tool.call",
            payload={
                "approval_id": int(approval.pk),
                "run_id": int(context.run_id or 0),
                "session_id": int(context.session_id or 0),
                "tool_name": spec.name,
                "risk_level": str(spec.risk_level.value),
                "requires_step_up": bool((approval.metadata or {}).get("requires_step_up")),
                "args_digest": str((approval.metadata or {}).get("args_digest") or ""),
            },
            scope=ScopeRef(kind="system", id="agent"),
            declared_risk=_guard_risk_for_tool(spec.risk_level),
        ),
        GuardActor(
            kind=ActorKind.AGENT,
            user_id=int(context.user_id or 0),
            session_ref=str(context.session_id or ""),
        ),
        idempotency_key=f"agent-tool:{approval.pk}",
    )


def _store_guard_reference(approval_id: int, guard_id: str) -> None:
    """把 Guard 记录写进审批元数据，便于会话卡与审批中心互查。"""
    approval = AgentApproval.objects.filter(pk=approval_id).only("id", "metadata").first()
    if approval is None:
        return
    metadata = dict(approval.metadata or {})
    metadata["guard_id"] = str(guard_id)
    AgentApproval.objects.filter(pk=approval_id).update(metadata=metadata)


async def request_approval(
    spec: ToolSpec,
    args: dict,
    context: ToolContext,
    *,
    requires_two_factor: bool = False,
    call_id: str = "",
) -> ApprovalOutcome:
    """创建审批并立即返回"待审批"，本轮正常收尾。

    不等待：把"待审批"作为工具结果交给模型（它据此说明"这个操作在等
    用户确认"），本轮以完整回答结束。用户决策后由
    `services/approval_resume.py` 续跑，把真实执行结果喂回模型。

    Parameters
    ----------
    spec:
        工具声明。
    args:
        工具参数。
    context:
        运行上下文。
    requires_two_factor:
        是否要求二次验证。
    call_id:
        模型侧调用标识；恢复路径按它定位那次调用。

    Returns
    -------
    ApprovalOutcome
        `approved=False` + `status=pending`；调用方据此返回"待审批"给模型，
        **不要**当作拒绝。
    """
    from asgiref.sync import sync_to_async

    # 本函数在 pydantic_ai 的异步上下文里被调用，而创建审批要走同步 ORM。
    # 直接在事件循环线程里查库会抛 SynchronousOnlyOperation——须挪进线程池。
    approval = await sync_to_async(
        create_tool_approval, thread_sensitive=False,
    )(spec, args, context, requires_two_factor=requires_two_factor, call_id_hint=call_id)
    if approval is None:
        return ApprovalOutcome(
            approved=False,
            approval_id=None,
            status=ApprovalStatus.CANCELLED,
            reason="缺少运行上下文，无法发起审批",
        )

    from src.apps.core.guard.contracts import Outcome

    guard_result = await sync_to_async(
        _submit_guard_approval,
        thread_sensitive=False,
    )(approval, spec, context)
    await sync_to_async(_store_guard_reference, thread_sensitive=False)(
        approval.pk,
        guard_result.guard_id,
    )
    raw_risk = spec.risk_level.value if isinstance(spec.risk_level, RiskLevel) else spec.risk_level
    risk_value = str(raw_risk or "").strip().lower()
    if guard_result.outcome is Outcome.PASS:
        if risk_value in {RiskLevel.DANGER.value, RiskLevel.SYSTEM.value}:
            Log.error(
                f"[Agent] 高危/系统级工具拒绝免确认自动放行 tool={spec.name} "
                f"risk={risk_value} guard_id={guard_result.guard_id}"
            )
            await sync_to_async(repo.decide_approval, thread_sensitive=False)(
                approver=approval.approver,
                approval_id=approval.pk,
                status=ApprovalStatus.REJECTED,
                otp_verified=False,
                reason="高危或系统级操作禁止自动放行",
            )
            return ApprovalOutcome(
                approved=False,
                approval_id=int(approval.pk),
                status=ApprovalStatus.REJECTED,
                reason="高危或系统级操作禁止自动放行",
            )
        # 预授权 / 低风险直接放行：同步批准 AgentApproval 并让调用方继续执行。
        approval = await sync_to_async(repo.decide_approval, thread_sensitive=False)(
            approver=approval.approver,
            approval_id=approval.pk,
            status=ApprovalStatus.APPROVED,
            otp_verified=False,
            reason="Guard pass",
        )
        from src.apps.agent.services.approval_resume import mark_tool_call_approved

        await sync_to_async(mark_tool_call_approved, thread_sensitive=False)(approval)
        return ApprovalOutcome(
            approved=True,
            approval_id=int(approval.pk),
            status=ApprovalStatus.APPROVED,
            reason="Guard 已放行",
        )

    # 把模型侧调用标识记进元数据：恢复路径要靠它定位那次调用。
    if call_id:
        await sync_to_async(_record_call_id, thread_sensitive=False)(
            approval.pk, call_id,
        )

    # 广播必须进线程池：`broadcast_approval_decision` 内部要读审批载荷
    # （同步 ORM）。直接在事件循环线程里调，载荷构建会抛
    # `SynchronousOnlyOperation` 并被广播的 try/except 吞掉——前端收到的
    # pending 广播缺载荷，审批卡渲染不出来（真机实测过该链路）。
    await sync_to_async(approval_service.broadcast_approval_decision, thread_sensitive=False)(
        context.session_id, approval.pk, "pending",
    )
    Log.info(
        f"[Agent] 工具 {spec.name} 已挂起待审批 approval={approval.pk} "
        f"call_id={call_id or '-'}（无限等待，直到用户决策）"
    )
    return ApprovalOutcome(
        approved=False,
        approval_id=int(approval.pk),
        status=ApprovalStatus.PENDING,
        reason="该操作需要用户确认，已提交审批等待处理",
    )


def approval_outcome_payload(outcome: ApprovalOutcome, spec: ToolSpec) -> dict[str, object]:
    """把待审批结果转成工具返回值。

    Parameters
    ----------
    outcome:
        审批结果。
    spec:
        工具声明。

    Returns
    -------
    dict[str, object]
        供 LLM 阅读的说明。
    """
    return {
        "approval_status": outcome.status,
        "approval_id": outcome.approval_id,
        "requires_approval": True,
        "tool": spec.name,
        "risk_level": str(spec.risk_level.value),
        "note": (
            "该操作需要用户确认后才会执行；用户批准后会自动继续。"
            if outcome.status == ApprovalStatus.PENDING
            else (outcome.reason or "操作未获批准")
        ),
    }


def load_approved_record(approval_id: int | None) -> AgentApproval | None:
    """读取已批准的审批记录。

    门控层用它把批准结论交给 `execute_tool`——插件工具凭这条记录签发执行
    委托。返回 `None` 表示审批不存在或未处于已批准状态（失败关闭：拿不到
    已批准记录就不签发任何委托）。

    Parameters
    ----------
    approval_id:
        审批主键。

    Returns
    -------
    AgentApproval | None
        已批准的记录，或 None。
    """
    if not approval_id:
        return None
    record = AgentApproval.objects.filter(pk=int(approval_id)).first()
    if record is None or record.status != ApprovalStatus.APPROVED:
        return None
    return record


def is_write_tool(spec: ToolSpec) -> bool:
    """是否为需要审批的写工具。

    Parameters
    ----------
    spec:
        工具声明。

    Returns
    -------
    bool
        非只读返回 True。
    """
    return spec.risk_level is not RiskLevel.READ


__all__ = [
    "ApprovalOutcome",
    "approval_outcome_payload",
    "create_tool_approval",
    "has_approval",
    "is_write_tool",
    "load_approved_record",
    "request_approval",
]
