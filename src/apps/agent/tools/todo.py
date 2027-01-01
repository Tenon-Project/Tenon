"""会话计划工具。"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.agent.services import planning
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec

MODULE_ID = "host.todo"
CATEGORY = "planning"


def _tool_update(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """替换当前会话的完整计划。"""
    if context.session_id is None:
        raise ValueError("当前上下文没有会话")
    return planning.update_plan(context.user, context.session_id, args)


def _tool_read(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取当前会话计划及版本。"""
    if context.session_id is None:
        raise ValueError("当前上下文没有会话")
    if args:
        raise ValueError("读取计划不接受额外参数")
    return planning.read_plan(context.user, context.session_id)


TODO_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="update_plan",
        description="创建或更新当前会话的多步计划，整体替换而非追加。先用 read_plan 获取版本。简单问答不必创建；受阻用 blocked，撤销用 cancelled，不能把未完成步骤标成 completed。并行任务需指定步骤 ID 和依赖关系。",
        parameters_schema={
            "type": "object", "additionalProperties": False,
            "properties": {
                "plan": {"type": "array", "maxItems": 50, "items": {
                    "type": "object", "additionalProperties": False,
                    "properties": {
                        "id": {"type": "string", "pattern": "^[A-Za-z0-9_-]+$", "maxLength": 64},
                        "depends_on": {"type": "array", "items": {"type": "string", "maxLength": 64},
                                       "maxItems": 50, "uniqueItems": True},
                        "artifacts": {"type": "array", "items": {"type": "string", "minLength": 1, "maxLength": 512}},
                        "step": {"type": "string", "minLength": 1, "maxLength": 500},
                        "status": {"type": "string", "enum": list(planning.PLAN_STATUSES)},
                    }, "required": ["step", "status"],
                }},
                "explanation": {"type": "string", "maxLength": 2000},
                "expected_version": {"type": "integer", "minimum": 0},
            }, "required": ["plan", "expected_version"],
        },
        risk_level=RiskLevel.READ, required_permission="agent.use", category=CATEGORY,
        timeout_seconds=10, handler=_tool_update, plan_mode_allowed=True,
    ),
    ToolSpec(
        name="read_plan",
        description="读取当前会话已持久化的计划、完成状态和版本；更新或恢复任务前使用。",
        parameters_schema={"type": "object", "properties": {}, "additionalProperties": False},
        risk_level=RiskLevel.READ, required_permission="agent.use", category=CATEGORY,
        timeout_seconds=10, handler=_tool_read, plan_mode_allowed=True,
    ),
)
