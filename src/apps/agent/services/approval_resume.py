"""审批通过后的续跑：把决策的真实结果喂回模型，接上被挂起的运行。

挂起风格（`approval_style=suspended`）下，工具需要审批时本轮运行**正常
结束**，模型看到的是"这个操作在等用户确认"。批准后不能只改数据库状态
了事——那一轮回答此刻断在半截，用户会看到"卡片变成已批准，但没有下文"。
本模块负责把断掉的那一轮接上：

1. 取出该审批对应的工具调用与它所属运行的历史（含挂起时的模型响应）；
2. 执行工具（批准路径）或构造拒绝结果；
3. 把决策的**真实结果**作为一条明确标注的系统回执追加进历史，再发起
   一轮正常 `run_stream`——模型看到"你之前申请的操作已被批准并执行，
   结果是 X"就接着把回答写完。不走 pydantic_ai 的 `deferred_tool_results`：
   本项目的审批在工具包装器里内联完成（`_invoke` 直接返回"待审批"作为
   普通 tool-return），历史里没有"未处理的 deferred 调用"，引擎会直接
   报 `UserError`，实测该入参也根本不会被消费（见
   `services.chat._resume_suspended_tool` 的说明）。
4. 续跑产物照常落库（助手消息 + 工具调用内联结构），并广播给前端。

为什么系统回执不能拼成一条普通用户消息：模型看到的"工具返回了什么"
必须带明确的系统来源标注，否则它会把工具输出当成用户输入，进而把结论
归因错（"用户告诉我有 3 台节点在线"）。

失败处理：续跑失败不吞掉——写进运行终态并广播，否则前端会一直显示
"处理中"。这是"已结束任务仍显示运行中"那类缺陷的同一根源。
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentApproval, ApprovalStatus, ToolCallStatus
from src.util.logger import Log


@dataclass(frozen=True)
class ResumeOutcome:
    """一次续跑的结果。

    Attributes
    ----------
    resumed:
        是否真的发起了续跑（审批不存在、状态不对或归属不符时为 False）。
    run_id:
        续跑使用的新运行主键；未发起时为 None。
    reason:
        未发起或失败时的说明。
    """

    resumed: bool
    run_id: int | None = None
    reason: str = ""


def _load_resume_context(approval_id: int) -> dict | None:
    """读取续跑所需的上下文（同步 ORM，须在线程池里调用）。

    Parameters
    ----------
    approval_id:
        审批主键。

    Returns
    -------
    dict | None
        含 `approval` / `tool_call` / `session` / `call_id` / `tool_name` /
        `args` / `approved`；审批不存在或不属于可续跑状态时返回 None。
    """
    approval = (
        AgentApproval.objects.select_related("tool_call", "session")
        .filter(pk=approval_id)
        .first()
    )
    if approval is None or approval.tool_call is None:
        return None
    metadata = dict(approval.metadata or {})
    call_id = str(metadata.get("call_id") or approval.tool_call.call_id or "")
    if not call_id:
        # 没有 call_id 就无法把结果与 deferred 调用对上——这是续跑的硬前提。
        Log.warning(f"[Agent] 审批 {approval_id} 缺少 call_id，无法续跑")
        return None
    return {
        "approval": approval,
        "tool_call": approval.tool_call,
        "session": approval.session,
        "call_id": call_id,
        "tool_name": str(approval.tool_call.tool_name),
        "args": dict(approval.tool_call.args_redacted or {}),
        "approved": approval.status == ApprovalStatus.APPROVED,
        "run_id": int(approval.run_id or 0),
        "session_id": int(approval.session_id or 0),
        "user_id": int(approval.approver_id or 0),
    }


def _tool_spec(tool_name: str):
    """按名字取工具声明。

    Parameters
    ----------
    tool_name:
        工具名。

    Returns
    -------
    ToolSpec | None
        工具声明；未注册时返回 None。
    """
    from src.apps.agent.tools.registry import all_tool_specs

    for spec in all_tool_specs():
        if spec.name == tool_name:
            return spec
    return None


def _build_tool_context(context: dict):
    """构造工具执行上下文（含画像所需的用户对象）。

    Parameters
    ----------
    context:
        `_load_resume_context` 的结果。

    Returns
    -------
    ToolContext | None
        工具上下文；用户不存在时返回 None。
    """
    from src.apps.user_manager.models import User

    from src.apps.agent.tools.base import ToolContext

    user = User.objects.filter(pk=context["user_id"]).first()
    if user is None:
        return None
    return ToolContext(
        user=user,
        user_id=int(user.pk),
        session_id=context["session_id"],
        run_id=context["run_id"],
        username=str(user.userName or ""),
    )


async def resume_after_approval(
    approval_id: int,
    *,
    consumer=None,
    owner=None,
) -> ResumeOutcome:
    """审批决策后恢复被挂起的运行。

    批准：真实执行工具，把结果作为 deferred tool result 喂回模型续跑。
    拒绝/过期：构造一条明确的拒绝结果同样喂回模型——让它知道"这条路
    被否了"并据此给出替代方案，而不是留下一句没有下文的半截回答。

    Parameters
    ----------
    approval_id:
        审批主键。
    consumer:
        可选的 consumer 实例（由 WS 决策路径提供）。有它时续跑会实时推流；
        没有（例如后台恢复）时仅落库。
    owner:
        会话所属用户；缺省时从审批的审批人取。

    Returns
    -------
    ResumeOutcome
        续跑结果。
    """
    from asgiref.sync import sync_to_async

    context = await sync_to_async(_load_resume_context, thread_sensitive=False)(approval_id)
    if context is None:
        return ResumeOutcome(resumed=False, reason="审批不存在或缺少调用标识")
    if context["session"] is None:
        return ResumeOutcome(resumed=False, reason="会话不存在")
    if not context["approved"] and not context["call_id"]:
        return ResumeOutcome(resumed=False, reason="缺少调用标识")

    spec = await sync_to_async(_tool_spec, thread_sensitive=False)(context["tool_name"])
    if spec is None:
        return ResumeOutcome(resumed=False, reason=f"工具 {context['tool_name']} 未注册")

    if owner is None:
        from src.apps.user_manager.models import User

        owner = await sync_to_async(
            lambda: User.objects.filter(pk=context["user_id"]).first(),
            thread_sensitive=False,
        )()
    if owner is None:
        return ResumeOutcome(resumed=False, reason="审批人不存在")

    from src.apps.agent.services import chat as chat_service

    try:
        outcome = await chat_service._resume_suspended_tool(
            context, spec, consumer=consumer, owner=owner,
        )
    except Exception as error:  # noqa: BLE001 - 续跑失败必须收敛而不是静默
        Log.exception(f"[Agent] 审批续跑失败 approval={approval_id}: {error}")
        return ResumeOutcome(resumed=False, reason=str(error))
    return outcome


def pending_call_ids(session_id: int) -> list[str]:
    """该会话当前仍在等待的 deferred 调用标识。

    用于断线重连时判断"这条会话是不是停在某个审批上"，以及批量恢复。

    Parameters
    ----------
    session_id:
        会话主键。

    Returns
    -------
    list[str]
        待审批调用标识列表。
    """
    rows = AgentApproval.objects.filter(
        session_id=session_id, status=ApprovalStatus.PENDING,
    ).values_list("metadata", flat=True)
    call_ids: list[str] = []
    for metadata in rows:
        value = str(dict(metadata or {}).get("call_id") or "").strip()
        if value:
            call_ids.append(value)
    return call_ids


def mark_tool_call_approved(approval) -> None:
    """把审批对应的工具调用状态推进为已批准。

    Parameters
    ----------
    approval:
        审批记录。
    """
    if approval is None or not getattr(approval, "tool_call_id", None):
        return
    repo.set_tool_call_status(approval.tool_call_id, status=ToolCallStatus.APPROVED)


__all__ = [
    "ResumeOutcome",
    "mark_tool_call_approved",
    "pending_call_ids",
    "resume_after_approval",
]
