"""命令域工具。

写操作在这里，因此门控（审批）必须生效：
- `command_execute` 是 `write` 级，`approve` 模式下需审批
- 只读工具（`group_list` / `command_status` / `command_history`）免审批

权限码与宿主一致：执行要求 `clusterTask`（集群任务权限），读历史要求
`viewAllNode`。用最终用户身份校验，Agent 不继承任何管理员权限。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.tools import command_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.command"
CATEGORY = "command"


def _tool_group_list(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出当前用户可见的节点组。

    Returns
    -------
    Mapping[str, object]
        节点组清单；命令工具需要 group_id 时从这里取。
    """
    groups = command_data.visible_groups(
        context.user,
        scope_group_ids=context.scope_group_ids,
        scope_node_uuids=context.scope_node_uuids,
    )
    return {"groups": list(groups), "total": len(groups)}


def _tool_command_execute(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """在节点组上执行命令。

    Parameters
    ----------
    args:
        `group_id` / `shell` / `base_path`。
    context:
        运行上下文。

    Returns
    -------
    Mapping[str, object]
        任务标识与目标节点。

    Raises
    ------
    ValueError
        缺少必填参数时抛出。
    """
    group_id = args.get("group_id")
    if group_id in (None, ""):
        raise ValueError("必须提供 group_id（可用 group_list 查看）")
    shell = str(args.get("shell") or "").strip()
    if not shell:
        raise ValueError("必须提供 shell")

    result = command_data.execute_command(
        context.user,
        group_id=int(group_id),
        shell=shell,
        base_path=str(args.get("base_path") or ""),
    )
    return {
        "task_uuid": result.task_uuid,
        "group_id": result.group_id,
        "shell": result.shell,
        "target_nodes": list(result.target_nodes),
        "state": "started",
        "message": "命令已提交，可用 command_status 查询结果",
    }


def _tool_command_status(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取命令任务的状态与输出。

    Raises
    ------
    ValueError
        缺少 `task_uuid` 时抛出。
    """
    task_uuid = str(args.get("task_uuid") or "").strip()
    if not task_uuid:
        raise ValueError("必须提供 task_uuid")
    return command_data.get_command_status(context.user, task_uuid)


def _tool_command_history(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出当前用户的命令执行历史。"""
    group_id = args.get("group_id")
    return command_data.list_command_history(
        context.user,
        group_id=int(group_id) if group_id not in (None, "") else None,
        limit=int(args.get("limit") or 20),
    )


#: 节点组 ID 参数描述。
_GROUP_ID_PROPERTY = {
    "type": "integer",
    "description": "节点组 ID（来自 group_list 工具）",
    "minimum": 0,
}


COMMAND_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="group_list",
        description="列出当前用户可见的节点组（集群）及其节点数。执行命令前先用它取 group_id。",
        parameters_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_group_list,
        plan_mode_allowed=True,
        resource_enumeration="node_group",
    ),
    ToolSpec(
        name="command_execute",
        description=(
            "在指定节点组上执行 Shell 命令。"
            "group_id 必须来自 group_list；提交后返回 task_uuid，"
            "用 command_status 查询执行结果。"
            "这会影响组内节点；单节点命令优先使用 dev_command_run。权限、命令限制与审批由宿主按当前策略判断。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "group_id": _GROUP_ID_PROPERTY,
                "shell": {
                    "type": "string",
                    "description": "要执行的 Shell 命令",
                    "minLength": 1,
                    "maxLength": 8192,
                },
                "base_path": {
                    "type": "string",
                    "description": "执行目录，留空用默认目录",
                    "default": "",
                    "maxLength": 512,
                },
            },
            "required": ["group_id", "shell"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.WRITE,
        required_permission="cluster.task.manage",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_command_execute,
    ),
    ToolSpec(
        name="command_status",
        description="读取命令任务状态与各节点输出（最多返回 100 行）。分别核对各节点结果，部分节点成功不代表整组成功。",
        parameters_schema={
            "type": "object",
            "properties": {
                "task_uuid": {
                    "type": "string",
                    "description": "命令任务 ID（来自 command_execute）",
                    "minLength": 1,
                    "maxLength": 64,
                },
            },
            "required": ["task_uuid"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_command_status,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="command_history",
        description="列出当前用户最近的命令执行历史，可按节点组筛选。",
        parameters_schema={
            "type": "object",
            "properties": {
                "group_id": _GROUP_ID_PROPERTY,
                "limit": {
                    "type": "integer",
                    "description": "返回条数",
                    "default": 20,
                    "minimum": 1,
                    "maximum": command_data.MAX_HISTORY,
                },
            },
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_command_history,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "COMMAND_TOOLS", "MODULE_ID"]
