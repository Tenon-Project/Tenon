"""文件与 Docker 域工具。

两个域共用「派发 → 取结果」的形态（结果用 `dev_result` 或
`dev_file_list` 的 request_id 查），因此这里只声明工具，数据访问在
`docker_data` / `dev_data`。

风险分级的关键点：**同一资源下读写混合**。Docker 的 `container` 资源既有
`list`（只读）也有 `remove`（危险）。因此不能按资源定风险等级，必须按
操作定——这是把 `DOCKER_READ_OPERATIONS` 单独列出来的原因。
"""
from __future__ import annotations

from typing import Mapping

from src.apps.agent.tools import dev_data, docker_data
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec


MODULE_ID = "host.docker"
CATEGORY = "docker"


#: Docker 资源枚举，供 schema 使用。
_RESOURCES = sorted(set(docker_data.DOCKER_RESOURCE_ALIASES.values()))

#: 全部允许的操作（跨资源去重），供 schema 提示。
_ALL_OPERATIONS = sorted({
    operation
    for operations in docker_data.DOCKER_ALLOWED_OPERATIONS.values()
    for operation in operations
})


def _tool_docker(node_uuid_arg: str, *, read_only: bool = False):
    """构造 Docker 操作工具的执行函数。

    Parameters
    ----------
    node_uuid_arg:
        参数里节点 UUID 的字段名（固定为 `node_uuid`，保留参数是为了让
        闭包显式）。
    read_only:
        是否为只读工具。为 True 时拒绝任何写操作——schema 里的
        `enum` 只是给 LLM 看的提示，不是安全边界。

    Returns
    -------
    Callable
        执行函数。
    """

    def _invoke(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
        """执行 Docker 操作并返回 request_id。"""
        node_uuid = str(args.get("node_uuid") or "").strip()
        resource = str(args.get("resource") or "").strip()
        operation = str(args.get("operation") or "").strip()
        if not node_uuid:
            raise ValueError("必须提供 node_uuid")
        if not resource or not operation:
            raise ValueError("必须提供 resource 与 operation")
        if read_only and not docker_data.is_docker_read_operation(operation):
            # 被塞进只读工具的写操作必须拒绝，而不是照做。
            raise PermissionError(
                f"docker_inspect 只接受只读操作，{operation!r} 属于写操作"
            )

        result = docker_data.dispatch_docker(
            context.user,
            node_uuid,
            resource=resource,
            operation=operation,
            payload=dict(args.get("payload") or {}),
        )
        return {
            "request_id": result.request_id,
            "status": result.status,
            "resource": resource,
            "operation": operation,
        }

    return _invoke


_NODE_UUID_PROPERTY = {
    "type": "string",
    "description": "节点 UUID（来自 node_list 工具）",
    "minLength": 1,
    "maxLength": 64,
}

_RESOURCE_PROPERTY = {
    "type": "string",
    "description": "Docker 资源类型",
    "enum": _RESOURCES,
}

_READ_OPERATIONS = sorted(docker_data.DOCKER_READ_OPERATIONS)

_PAYLOAD_PROPERTY = {
    "type": "object",
    "description": "操作参数，例如容器 ID（container_id）、镜像名（image）等",
    "additionalProperties": True,
}


DOCKER_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="docker_inspect",
        description=(
            "查询节点上的 Docker 状态（只读）。resource 与 operation 组合使用，"
            "例如 resource=container operation=list 列出容器、"
            "resource=image operation=list 列出镜像、"
            "resource=container operation=logs 读容器日志。"
            "返回 request_id 后用 dev_result 获取实际结果。"
            "可用只读操作：" + "、".join(_READ_OPERATIONS) + "。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": _NODE_UUID_PROPERTY,
                "resource": _RESOURCE_PROPERTY,
                "operation": {
                    "type": "string",
                    "description": "只读操作名",
                    "enum": _READ_OPERATIONS,
                },
                "payload": _PAYLOAD_PROPERTY,
            },
            "required": ["node_uuid", "resource", "operation"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.docker.read",
        category=CATEGORY,
        timeout_seconds=40,
        handler=_tool_docker("node_uuid", read_only=True),
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="docker_operate",
        description=(
            "对节点上的 Docker 资源执行操作，权限与审批由宿主按当前策略判断。"
            "例如启动/停止/重启/删除容器、拉取/删除镜像、compose up/down。"
            "可用操作见描述末尾；不确定时可先用 docker_inspect 确认资源存在。"
            "返回 request_id 后用 dev_result 核对结果，不把派发成功视为完成。"
            "全部允许操作：" + "、".join(_ALL_OPERATIONS) + "。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": _NODE_UUID_PROPERTY,
                "resource": _RESOURCE_PROPERTY,
                "operation": {
                    "type": "string",
                    "description": "写操作名",
                    "enum": _ALL_OPERATIONS,
                },
                "payload": _PAYLOAD_PROPERTY,
            },
            "required": ["node_uuid", "resource", "operation"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.DANGER,
        required_permission="node.docker.write",
        category=CATEGORY,
        timeout_seconds=90,
        handler=_tool_docker("node_uuid"),
    ),
)


FILE_CATEGORY = "file"


def _tool_file(args: Mapping[str, object], context: ToolContext, *, read_only: bool = False):
    """执行文件操作并返回 request_id。

    Parameters
    ----------
    args:
        工具参数。
    context:
        运行上下文。
    read_only:
        是否为只读工具；为 True 时拒绝写操作（schema 的 enum 只是提示）。

    Returns
    -------
    Mapping[str, object]
        request_id 与状态。

    Raises
    ------
    PermissionError
        只读工具收到写操作时抛出。
    """
    node_uuid = str(args.get("node_uuid") or "").strip()
    operation = str(args.get("operation") or "").strip()
    if not node_uuid:
        raise ValueError("必须提供 node_uuid")
    if not operation:
        raise ValueError("必须提供 operation")
    if read_only and not docker_data.is_file_read_operation(operation):
        raise PermissionError(
            f"file_inspect 只接受只读操作，{operation!r} 属于写操作"
        )
    result = dev_data.dispatch_file_action(
        context.user,
        node_uuid,
        operation=operation,
        payload=dict(args.get("payload") or {}),
    )
    return {
        "request_id": result.request_id,
        "status": result.status,
        "operation": operation,
    }


def _make_file_handler(*, read_only: bool):
    """构造文件工具的执行函数（固定 read_only 语义）。

    Parameters
    ----------
    read_only:
        是否只读。

    Returns
    -------
    Callable
        执行函数。
    """

    def _invoke(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
        """转调 `_tool_file`。"""
        return _tool_file(args, context, read_only=read_only)

    return _invoke


FILE_READ_OPERATIONS = sorted(docker_data.FILE_READ_OPERATIONS)
FILE_WRITE_OPERATIONS = sorted(
    set(dev_data.ALLOWED_FILE_OPERATIONS) - set(docker_data.FILE_READ_OPERATIONS)
)

FILE_TOOLS: tuple[ToolSpec, ...] = (
    ToolSpec(
        name="file_inspect",
        description=(
            "查看节点上的文件系统（只读）：列出目录、读取文件内容、查文件属性。"
            "返回 request_id 后用 dev_result 获取实际结果。"
            "operation 可选：" + "、".join(FILE_READ_OPERATIONS) + "。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": _NODE_UUID_PROPERTY,
                "operation": {
                    "type": "string",
                    "description": "只读文件操作",
                    "enum": FILE_READ_OPERATIONS,
                },
                "payload": {
                    "type": "object",
                    "description": "操作参数，例如 path",
                    "additionalProperties": True,
                },
            },
            "required": ["node_uuid", "operation"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.READ,
        required_permission="node.file.list",
        category=FILE_CATEGORY,
        timeout_seconds=30,
        handler=_make_file_handler(read_only=True),
        plan_mode_allowed=True,
    ),
    ToolSpec(
        name="file_modify",
        description=(
            "修改节点上的文件：写入、删除、创建目录、重命名、改权限。权限与审批由宿主按当前策略判断。"
            "返回 request_id 后用 dev_result 核对结果。"
            "operation 可选：" + "、".join(FILE_WRITE_OPERATIONS) + "。"
        ),
        parameters_schema={
            "type": "object",
            "properties": {
                "node_uuid": _NODE_UUID_PROPERTY,
                "operation": {
                    "type": "string",
                    "description": "写文件操作",
                    "enum": FILE_WRITE_OPERATIONS,
                },
                "payload": {
                    "type": "object",
                    "description": "操作参数，例如 path / content / mode",
                    "additionalProperties": True,
                },
            },
            "required": ["node_uuid", "operation"],
            "additionalProperties": False,
        },
        risk_level=RiskLevel.DANGER,
        required_permission="node.file.write",
        category=FILE_CATEGORY,
        timeout_seconds=30,
        handler=_make_file_handler(read_only=False),
    ),
)


__all__ = [
    "CATEGORY",
    "DOCKER_TOOLS",
    "FILE_CATEGORY",
    "FILE_TOOLS",
    "MODULE_ID",
]
