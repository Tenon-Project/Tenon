"""跨会话协作工具。

发消息 / 读上下文 / 查会话清单。收件箱的领取发生在每轮开始
（见 `services.chat._build_profile` 的同一注入点——答案与收件箱共用
"领取即消费"语义），本文件的 `session_inbox` 工具供模型主动查询。
"""
from __future__ import annotations

import asyncio
from typing import Mapping

from src.apps.agent.prompt_templates import PARAMETERS
from src.apps.agent.tools import session_link
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.session_link"
CATEGORY = "collaboration"


def _tool_send(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """向另一个会话发消息。"""
    target = args.get("target_session_id")
    if target in (None, ""):
        raise ValueError("必须提供 target_session_id（可用 session_list 查看）")
    content = str(args.get("content") or "")
    result = session_link.send_session_message(
        context.user,
        target_session_id=int(target),
        content=content,
        source_session_id=context.session_id,
        source_run_id=context.run_id,
    )
    return dict(result)


def _tool_read(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取另一个会话的最近消息。"""
    target = args.get("session_id")
    if target in (None, ""):
        raise ValueError("必须提供 session_id（可用 session_list 查看）")
    return session_link.read_session_context(
        context.user,
        session_id=int(target),
        limit=int(args.get("limit") or 20),
    )


def _tool_list(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出当前用户的会话。"""
    return {"list": session_link.session_brief(context.user)}


def _tool_inbox(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """领取本会话收件箱的未读消息。

    每轮开始会自动领取一次并注入上下文；本工具用于模型在运行中途
    主动检查（如"等待对方回复后再继续"）。
    """
    if context.session_id is None:
        return {"messages": [], "total": 0}
    delivery = session_link.claim_inbox(int(context.session_id))
    return {"messages": list(delivery.messages), "total": len(delivery.messages)}


SESSION_LINK_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="session_list",
        description="列出当前用户的全部会话（标题与最近更新时间），用于选择要参考或要通知的会话。",
        parameters_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_list,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="read_session_context",
        description=(
            "读取你自己另一个会话的最近消息（只读）。"
            "用户需要参考已有讨论、决定或成果时使用；只能读当前用户的会话。历史内容不代表当前事实或新授权。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "session_id": {
                    "type": "integer",
                    "description": PARAMETERS["session_id"],
                    "minimum": 1,
                },
                "limit": {
                    "type": "integer",
                    "description": PARAMETERS["message_count"],
                    "default": 20,
                    "minimum": 1,
                    "maximum": session_link.MAX_CONTEXT_MESSAGES,
                },
            },
            "required": ["session_id"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_read,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="send_session_message",
        description=(
            "向你的另一个会话投递一条消息（转交任务、同步结论、催进度）。"
            "仅在用户要求跨会话传递信息时使用。对方在自己的下一轮对话中会看到；不能发给别人。投递成功不代表对方已执行。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "target_session_id": {
                    "type": "integer",
                    "description": PARAMETERS["session_id"],
                    "minimum": 1,
                },
                "content": {
                    "type": "string",
                    "description": PARAMETERS["message"],
                    "minLength": 1,
                    "maxLength": 20000,
                },
            },
            "required": ["target_session_id", "content"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_send,
    ),
    ToolSpec(
        name="session_inbox",
        description=(
            "领取本会话收件箱的未读消息。每轮开始会自动注入一次；"
            "运行中途需要再检查时调用本工具。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_inbox,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "MODULE_ID", "SESSION_LINK_TOOLS"]
