"""监控域工具（只读）。

包含节点的实时占用、历史趋势、告警、集群概览。全部只读，因此计划模式
也能用——出方案必须先看清现状。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.tools import monitor_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.monitor"
CATEGORY = "monitor"


def _tool_node_usage(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取节点的实时资源占用。

    Parameters
    ----------
    args:
        `node_uuid`。
    context:
        运行上下文。

    Returns
    -------
    Mapping[str, object]
        当前 CPU/内存/磁盘占用。
    """
    node_uuid = _require_node_uuid(args)
    return monitor_data.current_usage(context.user, node_uuid)


def _tool_node_metrics(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取节点的历史指标趋势。

    Parameters
    ----------
    args:
        `node_uuid` / `metric` / `time_range`。
    context:
        运行上下文。

    Returns
    -------
    Mapping[str, object]
        时序数据与统计。
    """
    node_uuid = _require_node_uuid(args)
    result = monitor_data.query_metric(
        context.user,
        node_uuid,
        metric=str(args.get("metric") or "cpu"),
        time_range=str(args.get("time_range") or "1h"),
    )
    return result.as_payload()


def _require_node_uuid(args: Mapping[str, object]) -> str:
    """取必填的节点 UUID。

    Raises
    ------
    ValueError
        缺失或为空时抛出。
    """
    node_uuid = str(args.get("node_uuid") or "").strip()
    if not node_uuid:
        raise ValueError("必须提供 node_uuid")
    return node_uuid


#: 节点 UUID 参数的公用人话描述。
_NODE_UUID_PROPERTY = {
    "type": "string",
    "description": "节点 UUID（来自 node_list 工具）",
    "minLength": 1,
    "maxLength": 64,
}


MONITOR_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="node_usage",
        description=(
            "读取指定节点的**当前** CPU/内存/磁盘占用百分比与在线状态。"
            "这是瞬时值，不是历史趋势；需要趋势请用 node_metrics。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {"node_uuid": _NODE_UUID_PROPERTY},
            "required": ["node_uuid"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_node_usage,
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="node_metrics",
        description=(
            "读取指定节点在指定时间范围内的**历史**指标趋势，返回采样点与"
            "current/average/max/min 统计。metric 可选：" + "、".join(
                sorted(set(monitor_data.METRIC_FIELDS) | set(monitor_data.DISK_IO_FIELDS))
            ) + "；time_range 可选：" + "、".join(monitor_data.TIME_RANGES) + "。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": _NODE_UUID_PROPERTY,
                "metric": {
                    "type": "string",
                    "description": "指标名",
                    "enum": sorted(set(monitor_data.METRIC_FIELDS) | set(monitor_data.DISK_IO_FIELDS)),
                    "default": "cpu",
                },
                "time_range": {
                    "type": "string",
                    "description": "时间范围",
                    "enum": list(monitor_data.TIME_RANGES),
                    "default": "1h",
                },
            },
            "required": ["node_uuid"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=40,
        handler=_tool_node_metrics,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "MODULE_ID", "MONITOR_TOOLS"]