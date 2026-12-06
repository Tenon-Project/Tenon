"""审批决策的广播。

决策落库后，同会话的所有前端连接需要立即感知（审批卡翻面、挂起的运行
恢复）。走 `apps.core.realtime.channels_adapter`：项目规定 channel layer
的使用必须集中在核心适配层（有边界测试守着）。

历史注记：这里曾有"进程内信号表 + 数据库轮询"的双通道等待机制，供内联
阻塞的审批使用。审批改为**挂起 + 恢复**（决策前运行已结束，无需唤醒任何
协程）且**无限等待**（不设 TTL）之后，等待方不复存在，整套机制随之删除。
广播现在只有一个消费者：前端。

广播失败**不是**错误：数据库里已有终态，前端刷新后会从待审批列表里看到
最新状态。这里只记录日志，不向上抛。
"""
from __future__ import annotations

from src.apps.agent.models import AgentApproval, AgentToolCall
from src.util.logger import Log


def _wake_group(session_id) -> str:
    """审批广播组名。

    与会话事件用同一组：前端本来就连着这个组，不需要额外的组订阅。
    """
    return f"agent_session_{session_id}"


def broadcast_approval_decision(session_id, approval_id, status: str) -> None:
    """把审批决策广播出去。

    Parameters
    ----------
    session_id:
        会话主键；广播到该会话的组。
    approval_id:
        审批主键。
    status:
        决策后的状态（pending / approved / rejected / cancelled / expired）。
        `pending` 表示"刚刚需要一个审批"，消费方应转发为审批请求而不是
        决策通知。
    """
    from src.apps.core.realtime.channels_adapter import default_channels_node_adapter

    if not session_id:
        return
    payload: dict[str, object] = {
        "command": "approval_decided",
        "approval_id": str(approval_id),
        "status": str(status),
    }
    if str(status) == "pending":
        # 前端需要完整审批信息才能渲染审批卡：只给 id 等于让它无从下手。
        payload["approval"] = _approval_payload(approval_id)
    try:
        default_channels_node_adapter.send_to_group_sync(
            _wake_group(session_id),
            {
                "type": APPROVAL_WAKE_TYPE,
                "payload": payload,
            },
        )
    except Exception as error:  # noqa: BLE001 - 广播失败前端可刷新恢复
        Log.warning(
            f"[Agent] 审批广播失败 approval={approval_id}: {error}"
        )


#: channel layer 控制消息类型（对应 consumer 的 `agent_session_control`）。
APPROVAL_WAKE_TYPE = "agent_session_control"


def _approval_payload(approval_id) -> dict[str, object]:
    """读取审批的展示载荷，供前端渲染审批卡。

    Parameters
    ----------
    approval_id:
        审批主键。

    Returns
    -------
    dict[str, object]
        `approval_id` / `call_id` / `tool_name` / `args` / `risk_level` /
        `needs_otp`；读取失败时只返回 id，让前端至少能显示一条骨架而不是
        整块缺失。
    """
    try:
        approval = AgentApproval.objects.filter(pk=int(approval_id)).first()
        if approval is None:
            return {"approval_id": str(approval_id)}
        tool_call = approval.tool_call
        metadata = dict(approval.metadata or {})
        return {
            "approval_id": str(approval.pk),
            "call_id": str(metadata.get("call_id") or (tool_call.call_id if tool_call else "") or ""),
            "tool_call_id": str(approval.tool_call_id or ""),
            "tool_name": str(tool_call.tool_name if tool_call else ""),
            "args": dict(tool_call.args_redacted or {}) if tool_call else {},
            "risk_level": str(tool_call.risk_level if tool_call else ""),
            "needs_otp": bool(metadata.get("requires_step_up")),
            "status": str(approval.status),
        }
    except Exception as error:  # noqa: BLE001 - 展示载荷失败不该炸掉广播
        Log.warning(f"[Agent] 读取审批展示载荷失败 approval={approval_id}: {error}")
        return {"approval_id": str(approval_id)}


def pending_approvals(session_id) -> list[dict[str, object]]:
    """会话当前的全部待审批（供重连重放，刷新后审批卡不丢）。

    无限等待语义下，待审批可以存活任意久；断线重连必须把它们重新交给
    前端，否则用户刷新后审批卡消失，既没法批准也不知道有什么在等。

    Parameters
    ----------
    session_id:
        会话主键。

    Returns
    -------
    list[dict[str, object]]
        展示载荷列表，按创建时间正序。
    """
    rows = (
        AgentApproval.objects.filter(session_id=session_id, status="pending")
        .order_by("id")
        .values_list("id", flat=True)
    )
    return [_approval_payload(approval_id) for approval_id in rows]


__all__ = [
    "APPROVAL_WAKE_TYPE",
    "broadcast_approval_decision",
    "pending_approvals",
]
