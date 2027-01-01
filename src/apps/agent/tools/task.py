"""后台长任务工具。

启动（start）→ 增量读输出（output）→ 中止（stop）/ 列表（list）。
与 `command_execute` 的区别：那个是"提交并轮询"，本组工具面向**长任务**——
输出按游标增量返回，不重发全文；中止走宿主状态机事务。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.prompt_templates import PARAMETERS
from src.apps.agent.tools import task_store
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.task"
CATEGORY = "task"


def _tool_start(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """启动后台任务。"""
    node_uuid = str(args.get("node_uuid") or "").strip()
    if not node_uuid:
        raise ValueError("必须提供 node_uuid（可用 node_list 查看）")
    handle = task_store.start_task(
        context.user,
        session_id=context.session_id,
        run_id=context.run_id,
        node_uuid=node_uuid,
        command=str(args.get("command") or ""),
        base_path=str(args.get("base_path") or ""),
    )
    return {
        "task_id": handle.task_id,
        "task_uuid": handle.task_uuid,
        "status": handle.status,
        "message": "任务已启动，用 task_output 增量读取输出，task_stop 可中止",
    }


def _tool_output(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """增量读取任务输出。"""
    task_id = args.get("task_id")
    if task_id in (None, ""):
        raise ValueError("必须提供 task_id（来自 task_start）")
    return task_store.read_output(
        context.user,
        int(task_id),
        max_chars=int(args.get("max_chars") or task_store.MAX_OUTPUT_CHARS),
    )


def _tool_stop(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """中止任务。"""
    task_id = args.get("task_id")
    if task_id in (None, ""):
        raise ValueError("必须提供 task_id")
    return task_store.stop_task(
        context.user,
        int(task_id),
        reason=str(args.get("reason") or "用户中止"),
    )


def _tool_list(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出后台任务。"""
    return {
        "list": task_store.list_tasks(
            context.user,
            session_id=context.session_id,
            limit=int(args.get("limit") or 30),
        )
    }


TASK_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="task_start",
        description=(
            "在指定节点启动**后台长任务**（构建、日志跟踪、批量处理等）。"
            "立即返回 task_id；用 task_output 增量读取输出、task_stop 中止。"
            "权限、命令限制与审批由宿主按当前策略判断。启动成功不代表任务完成，不要重复提交同一任务。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": {
                    "type": "string",
                    "description": PARAMETERS["node_uuid"],
                    "minLength": 1,
                    "maxLength": 64,
                },
                "command": {
                    "type": "string",
                    "description": PARAMETERS["command"],
                    "minLength": 1,
                    "maxLength": 8192,
                },
                "base_path": {
                    "type": "string",
                    "description": PARAMETERS["cwd"],
                    "default": "",
                    "maxLength": 512,
                },
            },
            "required": ["node_uuid", "command"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="cluster.task.manage",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_start,
    ),
    ToolSpec(
        name="task_output",
        description=(
            "增量读取后台任务输出：只返回自上次调用以来的新增部分，"
            "不重发全文。status 为 running 时可稍后再读；空输出不代表完成，以任务状态和结果为准。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "task_id": {
                    "type": "integer",
                    "description": PARAMETERS["task_ref"],
                    "minimum": 1,
                },
                "max_chars": {
                    "type": "integer",
                    "description": PARAMETERS["chars"],
                    "default": task_store.MAX_OUTPUT_CHARS,
                    "minimum": 200,
                    "maximum": 50000,
                },
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="cluster.task.manage",
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_output,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="task_stop",
        description="中止一个仍在运行的后台任务（走宿主状态机，写入审计）。",
        parameters_schema={
            "type": "object",
            "properties": {
                "task_id": {
                    "type": "integer",
                    "description": PARAMETERS["task_id"],
                    "minimum": 1,
                },
                "reason": {
                    "type": "string",
                    "description": PARAMETERS["stop_reason"],
                    "default": "用户中止",
                    "maxLength": 512,
                },
            },
            "required": ["task_id"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="cluster.task.manage",
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_stop,
    ),
    ToolSpec(
        name="task_list",
        description="列出后台任务及当前状态，用于确认哪些还在跑。",
        parameters_schema={
            "type": "object",
            "properties": {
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
        required_permission="cluster.task.manage",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_list,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "MODULE_ID", "TASK_TOOLS"]
