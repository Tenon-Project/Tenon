"""节点域工具（只读）。

这一批是 Agent 最基础的查询能力：列节点、读详情。它们也是计划模式的
全部可用工具——计划模式要能看清现状才谈得上出方案，但不能有任何副作用。

写操作（重启、关机、执行命令）属于各自业务域（`command` / `system`），
在阶段 4c 随 ops 拆域一并接入。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.tools import node_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


#: 工具所属模块标识，用于注册命名空间与审计归属。
MODULE_ID = "host.node"

#: 业务分类，前端按它分组展示。
CATEGORY = "node"


def _tool_list_nodes(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """列出当前用户可见的节点。

    Parameters
    ----------
    args:
        `online_only` / `limit`。
    context:
        运行上下文；用它的用户对象做可见范围过滤。

    Returns
    -------
    Mapping[str, object]
        节点列表与总数。
    """
    return node_data.list_nodes(
        context.user,
        online_only=bool(args.get("online_only") is True),
        limit=int(args.get("limit") or 100),
        scope_node_uuids=context.scope_node_uuids,
    )


def _tool_get_node_status(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
    """读取单个节点的状态与资源占用。

    Parameters
    ----------
    args:
        `node_uuid`。
    context:
        运行上下文。

    Returns
    -------
    Mapping[str, object]
        节点详情。

    Raises
    ------
    ValueError
        缺少 `node_uuid` 时抛出。
    """
    node_uuid = str(args.get("node_uuid") or "").strip()
    if not node_uuid:
        raise ValueError("必须提供 node_uuid")
    return node_data.get_node_detail(context.user, node_uuid)


NODE_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="node_list",
        description=(
            "列出当前用户可见的服务器节点及其在线状态。"
            "可按 online_only 只看在线节点。返回 uuid、名称、在线状态、分组与操作系统。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "online_only": {
                    "type": "boolean",
                    "description": "只返回在线节点",
                    "default": False,
                },
                "limit": {
                    "type": "integer",
                    "description": "返回节点数上限",
                    "default": 100,
                    "minimum": 1,
                    "maximum": node_data.MAX_NODES_PER_QUERY,
                },
            },
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_list_nodes,
        plan_mode_allowed=True,
        resource_enumeration="node",
    ),
    ToolSpec(
        name="node_status",
        description=(
            "读取指定节点的在线状态、主机名、操作系统与 CPU/内存/磁盘占用百分比。"
            "node_uuid 必须是 node_list 返回的 uuid。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": {
                    "type": "string",
                    "description": "节点 UUID（来自 node_list）",
                    "minLength": 1,
                    "maxLength": 64,
                },
            },
            "required": ["node_uuid"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.view",
        category=CATEGORY,
        timeout_seconds=20,
        handler=_tool_get_node_status,
        plan_mode_allowed=True,
    ),
)


__all__ = ["CATEGORY", "MODULE_ID", "NODE_TOOLS"]