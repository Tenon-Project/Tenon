"""面板宿主操作工具：文件、命令、配置与重启。

这是第二批 **SYSTEM 级** 工具（与 power 域并列）——作用于面板所在服务
器本体。全部工具要求 `managePanelHost` 权限（声明为 danger 级、默认只
授予超管角色），SYSTEM 级门控（审批 + 二次验证、任何档位不豁免）由
`apps.agent.tools.modes.decide_for_mode` 兜底，工具自身零门控代码。

幂等键对写操作必填：重复写文件 / 重复执行命令 / 重复派发重启都会造成
真实副作用，不能靠"用户小心点"来保证。重启是派发语义（见
`host_ops_data.restart_panel`），不把派发伪装成完成。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.prompt_templates import PARAMETERS
from src.apps.agent.tools import host_ops_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec

MODULE_ID = "host.panel"
CATEGORY = "host_panel"

_IDEMPOTENCY_PROPERTY = {
    "type": "string",
    "description": PARAMETERS["write_key"],
    "minLength": 1,
    "maxLength": 96,
}

_PATH_PROPERTY = {
    "type": "string",
    "description": PARAMETERS["panel_path"],
    "minLength": 1,
    "maxLength": 1024,
}


def _tool_read_file(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取宿主文件。"""
    return host_ops_data.read_host_file(context.user, str(args.get("path") or ""))


def _tool_write_file(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """写入宿主文件（覆盖语义）。"""
    return host_ops_data.write_host_file(
        context.user,
        str(args.get("path") or ""),
        str(args.get("content") or ""),
        str(args.get("idempotency_key") or ""),
    )


def _tool_list_dir(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出宿主目录。"""
    return host_ops_data.list_host_dir(context.user, str(args.get("path") or ""))


def _tool_execute_command(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """在宿主执行命令。"""
    return host_ops_data.execute_host_command(
        context.user,
        str(args.get("command") or ""),
        int(args.get("timeout_seconds") or 30),
        str(args.get("idempotency_key") or ""),
    )


def _tool_update_config(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """修改一条系统配置。"""
    return host_ops_data.update_panel_config(
        context.user,
        str(args.get("path") or ""),
        str(args.get("value") or ""),
        str(args.get("idempotency_key") or ""),
    )


def _tool_restart(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """派发面板重启。"""
    return host_ops_data.restart_panel(
        context.user,
        str(args.get("idempotency_key") or ""),
        str(args.get("reason") or ""),
    )


def _tool_operation_status(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取当前用户的宿主执行回执。"""
    return host_ops_data.host_operation_status(context.user, int(args["operation_id"]))


HOST_OPS_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="panel_operation_status",
        description="查看自己发起的面板宿主操作回执。结果待确认时先检查实际状态，不重放原命令或重启。",
        parameters_schema={"type": "object", "properties": {"operation_id": {"type": "integer", "minimum": 1}}, "required": ["operation_id"], "additionalProperties": False},
        risk_level=RiskLevel.READ,
        required_permission="agent.panel_host.manage",
        superuser_only=True,
        category=CATEGORY,
        handler=_tool_operation_status,
    ),
    ToolSpec(
        name="panel_read_file",
        description="读取面板所在服务器上的一个文件（文本；超过 256KB 截断）。",
        parameters_schema={
            "type": "object",
            "properties": {"path": _PATH_PROPERTY},
            "required": ["path"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="agent.panel_host.manage",
        superuser_only=True,
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_read_file,
    ),
    ToolSpec(
        name="panel_write_file",
        description=(
            "覆盖写面板服务器上的一个文件（父目录必须已存在）。需要审批并通过二次验证；"
            "必须提供幂等键。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "path": _PATH_PROPERTY,
                "content": {"type": "string", "description": PARAMETERS["overwrite"], "maxLength": 262144},
                "idempotency_key": _IDEMPOTENCY_PROPERTY,
            },
            "required": ["path", "content", "idempotency_key"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="agent.panel_host.manage",
        superuser_only=True,
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_write_file,
    ),
    ToolSpec(
        name="panel_list_dir",
        description="列出面服务器上一个目录的直接子项（最多 500 条）。",
        parameters_schema={
            "type": "object",
            "properties": {"path": _PATH_PROPERTY},
            "required": ["path"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="agent.panel_host.manage",
        superuser_only=True,
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_list_dir,
    ),
    ToolSpec(
        name="panel_execute_command",
        description=(
            "在面板所在服务器执行一条 shell 命令（禁用命令列表对超管同样生效）。"
            "需要审批并通过二次验证；必须提供幂等键；超时按未完成报告。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": PARAMETERS["shell_source"], "minLength": 1, "maxLength": 4096},
                "timeout_seconds": {"type": "integer", "description": PARAMETERS["wait_seconds"], "minimum": 1, "maximum": 120},
                "idempotency_key": _IDEMPOTENCY_PROPERTY,
            },
            "required": ["command", "idempotency_key"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="agent.panel_host.manage",
        superuser_only=True,
        category=CATEGORY,
        timeout_seconds=125,
        handler=_tool_execute_command,
    ),
    ToolSpec(
        name="panel_update_config",
        description=(
            "修改一条系统配置（section.key 点分路径；受保护项拒绝）。"
            "需要审批并通过二次验证；必须提供幂等键。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": PARAMETERS["config_path"], "minLength": 1, "maxLength": 200},
                "value": {"type": "string", "description": PARAMETERS["new_value"], "maxLength": 8192},
                "idempotency_key": _IDEMPOTENCY_PROPERTY,
            },
            "required": ["path", "value", "idempotency_key"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="agent.panel_host.manage",
        superuser_only=True,
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_update_config,
    ),
    ToolSpec(
        name="panel_restart",
        description=(
            "派发面板主进程重启（SIGTERM 由部署层拉起，派发后连接会断开）。"
            "需要审批并通过二次验证；必须提供幂等键避免重复重启。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "idempotency_key": _IDEMPOTENCY_PROPERTY,
                "reason": {"type": "string", "description": PARAMETERS["restart_reason"], "maxLength": 512},
            },
            "required": ["idempotency_key"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="agent.panel_host.manage",
        superuser_only=True,
        category=CATEGORY,
        timeout_seconds=30,
        handler=_tool_restart,
    ),
)

__all__ = ["CATEGORY", "HOST_OPS_TOOLS", "MODULE_ID"]
