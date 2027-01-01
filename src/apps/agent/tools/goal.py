"""持久目标与预算工具。

目标覆盖建立、查询和状态推进；用量来自宿主计量。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.prompt_templates import PARAMETERS
from src.apps.agent.tools import goal_store
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.goal"
CATEGORY = "planning"


def _tool_create(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """建立目标。"""
    if context.session_id is None:
        raise ValueError("当前上下文没有会话，无法建立目标")
    record = goal_store.create_goal(
        context.user,
        session_id=int(context.session_id),
        objective=str(args.get("objective") or ""),
        success_criteria=str(args.get("success_criteria") or ""),
        budget_tokens=int(args.get("budget_tokens") or 0),
        budget_seconds=int(args.get("budget_seconds") or 0),
        budget_cost_micros=int(args.get("budget_cost_micros") or 0),
        idempotency_key=str(args.get("idempotency_key") or "").strip() or None,
    )
    return goal_store.view_of(record).as_payload() | {"created": True}


def _tool_status(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """查询单个目标或列表。"""
    goal_id = args.get("goal_id")
    if goal_id not in (None, ""):
        record = goal_store.get_goal(context.user, int(goal_id))
        return goal_store.view_of(record).as_payload()

    records = goal_store.list_goals(
        context.user,
        status=str(args.get("status") or ""),
        limit=int(args.get("limit") or 30),
        session_id=context.session_id,
    )
    return {
        "list": [goal_store.view_of(item).as_payload() for item in records],
        "total": len(records),
    }


def _tool_advance(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """推进目标状态。"""
    goal_id = args.get("goal_id")
    if goal_id in (None, ""):
        raise ValueError("必须提供 goal_id")
    record = goal_store.transition_goal(
        context.user,
        int(goal_id),
        target=str(args.get("target") or ""),
        blocked_reason=str(args.get("blocked_reason") or ""),
        result_summary=str(args.get("result_summary") or ""),
        expected_version=int(args["expected_version"]),
    )
    return goal_store.view_of(record).as_payload()


GOAL_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="goal_create",
        description=(
            "用户要求持续推进或跨轮次追踪时建立持久目标；单次问答与普通步骤清单无需创建。"
            "必须写明可核查的完成标准。预算三项可选，仅使用用户提供的预算，0 表示不限。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "objective": {
                    "type": "string",
                    "description": PARAMETERS["goal"],
                    "minLength": 4,
                    "maxLength": 2000,
                },
                "success_criteria": {
                    "type": "string",
                    "description": PARAMETERS["criteria"],
                    "minLength": 4,
                    "maxLength": 2000,
                },
                "budget_tokens": {
                    "type": "integer",
                    "description": PARAMETERS["tokens"],
                    "default": 0,
                    "minimum": 0,
                },
                "budget_seconds": {
                    "type": "integer",
                    "description": PARAMETERS["seconds"],
                    "default": 0,
                    "minimum": 0,
                },
                "budget_cost_micros": {
                    "type": "integer",
                    "description": PARAMETERS["cost"],
                    "default": 0,
                    "minimum": 0,
                },
                "idempotency_key": {
                    "type": "string",
                    "description": PARAMETERS["goal_key"],
                    "maxLength": 128,
                },
            },
            "required": ["objective", "success_criteria"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_create,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="goal_status",
        description=(
            "查询目标状态：给 goal_id 查单个（含剩余预算比例），"
            "不给则按状态列出。长任务每轮开始时先查一次。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "goal_id": {
                    "type": "integer",
                    "description": PARAMETERS["optional_goal"],
                    "minimum": 1,
                },
                "status": {
                    "type": "string",
                    "description": PARAMETERS["status_filter"],
                    "enum": ["active", "completed", "blocked", "abandoned"],
                },
                "limit": {
                    "type": "integer",
                    "description": PARAMETERS["limit"],
                    "default": 30,
                    "minimum": 1,
                    "maximum": 100,
                },
            },
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_status,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="goal_advance",
        description=(
            "推进目标状态：completed（达成）/ blocked（受阻，必须写原因）"
            "/ abandoned（放弃）/ active（从 blocked 解除继续）。"
            "终态不可再迁移。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "goal_id": {
                    "type": "integer",
                    "description": PARAMETERS["goal_id"],
                    "minimum": 1,
                },
                "target": {
                    "type": "string",
                    "description": PARAMETERS["target_status"],
                    "enum": ["active", "completed", "blocked", "abandoned"],
                },
                "blocked_reason": {
                    "type": "string",
                    "description": PARAMETERS["blocker"],
                    "maxLength": 2000,
                },
                "result_summary": {
                    "type": "string",
                    "description": PARAMETERS["outcome"],
                    "maxLength": 2000,
                },
                "expected_version":{"type":"integer","minimum":1,"description":PARAMETERS["goal_version"]},
            },
            "required": ["goal_id", "target","expected_version"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="agent.use",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_advance,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "GOAL_TOOLS", "MODULE_ID"]
