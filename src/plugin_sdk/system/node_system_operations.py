"""受控节点重启与关机的固定系统服务客户端。"""

from __future__ import annotations

from dataclasses import dataclass

from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway


@dataclass(frozen=True)
class NodeSystemOperationStartRequest:
    node_id: str
    operation: str
    idempotency_key: str
    reason: str = ""


@dataclass(frozen=True)
class NodeSystemOperationRequest:
    node_id: str
    operation_id: str


@dataclass(frozen=True)
class NodeSystemOperation:
    operation_id: str
    node_id: str
    operation: str
    status: str
    source: str
    force: bool
    error_code: str = ""
    error_message: str = ""


def _operation(raw: object) -> NodeSystemOperation:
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
        super().__init__(gateway)

    def start(self, *, node_id: str, operation: str, idempotency_key: str, reason: str = "") -> NodeSystemOperation:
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
