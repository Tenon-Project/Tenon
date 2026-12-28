"""受控节点重启与关机的固定系统服务客户端。"""

from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


@dataclass(frozen=True)
class NodeSystemOperationStartRequest:
    """启动节点系统操作的请求，携带幂等键与原因。"""

    node_id: str
    operation: str
    idempotency_key: str
    reason: str = ""


@dataclass(frozen=True)
class NodeSystemOperationRequest:
    """读取单个节点系统操作的请求。"""

    node_id: str
    operation_id: str


@dataclass(frozen=True)
class NodeSystemOperation:
    """节点系统操作状态：来源、强制标记与错误信息。"""

    operation_id: str
    node_id: str
    operation: str
    status: str
    source: str
    force: bool
    error_code: str = ""
    error_message: str = ""


def _operation(raw: object) -> NodeSystemOperation:
    """把宿主返回的原始结果归一化为 ``NodeSystemOperation``。

    Args:
        raw: 网关返回的操作对象或映射。

    Returns:
        归一化后的节点系统操作对象。

    Raises:
        TypeError: 返回结果不是操作对象或映射时抛出。
    """
    if isinstance(raw, NodeSystemOperation):
        return raw
    if not isinstance(raw, dict):
        raise TypeError("宿主返回的节点系统操作不符合契约")
    return NodeSystemOperation(
        operation_id=str(raw["operation_id"]),
        node_id=str(raw["node_uuid"]),
        operation=str(raw["operation"]),
        status=str(raw["status"]),
        source=str(raw.get("source") or ""),
        force=bool(raw.get("force")),
        error_code=str(raw.get("error_code") or ""),
        error_message=str(raw.get("error_message") or ""),
    )


class NodeSystemOperationClient(FixedSystemClient):
    """仅表达重启或关机意图；宿主负责权限、审批、审计与节点通信。"""

    __slots__ = ()

    def __init__(self, gateway: SystemGateway):
        """保存宿主注入的系统服务网关。"""
        super().__init__(gateway)

    def start(self, *, node_id: str, operation: str, idempotency_key: str, reason: str = "") -> NodeSystemOperation:
        """启动一次节点重启或关机操作。

        Args:
            node_id: 节点 ID。
            operation: 操作类型（重启/关机）。
            idempotency_key: 幂等键，防止重复启动。
            reason: 操作原因说明。

        Returns:
            已启动的系统操作对象。

        Raises:
            TypeError: 宿主返回的操作不符合契约时抛出。
        """
        return _operation(self._dispatch(
            "node_system_operations",
            "operation.start",
            NodeSystemOperationStartRequest(
                node_id=str(node_id),
                operation=str(operation),
                idempotency_key=str(idempotency_key),
                reason=str(reason),
            ),
        ))

    def get_operation(self, *, node_id: str, operation_id: str) -> NodeSystemOperation:
        """读取单个节点系统操作的当前状态。

        Args:
            node_id: 节点 ID。
            operation_id: 操作 ID。

        Returns:
            节点系统操作对象。

        Raises:
            TypeError: 宿主返回的操作不符合契约时抛出。
        """
        return _operation(self._dispatch(
            "node_system_operations",
            "operation.read",
            NodeSystemOperationRequest(node_id=str(node_id), operation_id=str(operation_id)),
        ))


__all__ = [
    "NodeSystemOperation",
    "NodeSystemOperationClient",
    "NodeSystemOperationRequest",
    "NodeSystemOperationStartRequest",
]
