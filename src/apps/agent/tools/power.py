"""电源域工具：节点重启与关机。

这是唯一一批 **SYSTEM 级** 工具——执行会让节点失联，可能导致服务中断。

门控语义（`apps.agent.tools.modes.decide_for_mode`）：
- 未绑定二次验证时**抛错拒绝**，不跳过验证
- 绑定后仍需审批，且标记 `requires_two_factor=True`
- **任何档位都不豁免**，包括 `full_access`（系统级操作在四档里都要审批）

幂等键是必填参数：电源操作重复执行会造成真实的服务中断，不能靠"用户
小心点"来保证。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.tools import power_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.power"
CATEGORY = "power"


def _tool_power(operation: str):
    """构造电源操作工具的执行函数。

    Parameters
    ----------
    operation:
        固定的电源操作名（`reboot` / `shutdown`）。**由声明固定而不是由
        参数传入**：让模型在参数里选"重启还是关机"，等于把不可逆选择的
        错误率交给模型。

    Returns
    -------
    Callable
        执行函数。
    """

    def _invoke(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
        """提交电源操作。"""
        node_uuid = str(args.get("node_uuid") or "").strip()
        if not node_uuid:
            raise ValueError("必须提供 node_uuid")
        result = power_data.submit_power_operation(
            context.user,
            node_uuid=node_uuid,
            operation=operation,
            idempotency_key=str(args.get("idempotency_key") or ""),
            reason=str(args.get("reason") or ""),
        )
        return {
            "operation_id": result.operation_id,
            "node_uuid": result.node_uuid,
            "operation": result.operation,
            "status": result.status,
            "message": "操作已提交，用 power_status 查询执行状态",
        }

    return _invoke


def _tool_power_status(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取电源操作状态。"""
    operation_id = str(args.get("operation_id") or "").strip()
    if not operation_id:
        raise ValueError("必须提供 operation_id")
    return power_data.read_power_operation(context.user, operation_id)


_NODE_UUID_PROPERTY = {
    "type": "string",
    "description": "节点 UUID（来自 node_list 工具）",
    "minLength": 1,
    "maxLength": 64,
}

_IDEMPOTENCY_PROPERTY = {
    "type": "string",
    "description": (
        "幂等键，必填。同一幂等键重复提交不会重复执行——"
        "电源操作不可逆，重复调用会造成真实的服务中断。"
    ),
    "minLength": 1,
    "maxLength": 96,
}

_REASON_PROPERTY = {
    "type": "string",
    "description": "操作原因，会写入审计",
    "default": "",
    "maxLength": 512,
}


POWER_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="node_reboot",
        description=(
            "重启指定节点。**会中断节点上所有服务**，需要人工审批并通过二次验证。"
            "必须提供幂等键以避免重复重启。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": _NODE_UUID_PROPERTY,
                "idempotency_key": _IDEMPOTENCY_PROPERTY,
                "reason": _REASON_PROPERTY,
            },
            "required": ["node_uuid", "idempotency_key"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="node.power.reboot",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_power("reboot"),
    ),
    ToolSpec(
        name="node_shutdown",
        description=(
            "关闭指定节点。**节点会离线直到人工开机**，需要人工审批并通过二次验证。"
            "必须提供幂等键以避免重复关机。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": _NODE_UUID_PROPERTY,
                "idempotency_key": _IDEMPOTENCY_PROPERTY,
                "reason": _REASON_PROPERTY,
            },
            "required": ["node_uuid", "idempotency_key"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.SYSTEM,
        required_permission="node.power.shutdown",
        category=CATEGORY,
        timeout_seconds=60,
        handler=_tool_power("shutdown"),
    ),
    ToolSpec(
        name="power_status",
        description="查询重启或关机操作的执行状态（pending / dispatched / 完成 / 失败）。",
        parameters_schema={
            "type": "object",
            "properties": {
                "operation_id": {
                    "type": "string",
                    "description": "提交电源操作时返回的 operation_id",
                    "minLength": 1,
                    "maxLength": 64,
                },
            },
            "required": ["operation_id"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_power_status,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "MODULE_ID", "POWER_TOOLS"]