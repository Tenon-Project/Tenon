"""结构化节点服务与防火墙系统服务客户端。"""
from __future__ import annotations
from dataclasses import dataclass
from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway

@dataclass(frozen=True)
class NodeSystemManagementCapabilitiesRequest:
    """读取节点服务与防火墙能力的请求。"""

    node_id: str
@dataclass(frozen=True)
class NodeSystemManagementCapabilities:
    """节点能力资料：平台、服务/防火墙后端与可用操作。"""

    node_id: str; platform: str; service_backend: str; firewall_backend: str
    service_operations: tuple[str, ...]; firewall_capabilities: tuple[str, ...]; reasons: tuple[str, ...] = ()
@dataclass(frozen=True)
class NodeSystemManagementStartRequest:
    """启动系统管理操作的请求，携带幂等键与可选规则。"""

    node_id: str; domain: str; operation: str; idempotency_key: str; resource_id: str = ""; service_ids: tuple[str, ...] = (); rule: dict[str, object] | None = None; preview_operation: str = "create"
@dataclass(frozen=True)
class NodeSystemManagementOperationRequest:
    """读取单个系统管理操作的请求。"""

    node_id: str; operation_id: str
@dataclass(frozen=True)
class NodeSystemManagementOperation:
    """系统管理操作状态：风险连接标记、预览与结果。"""

    operation_id: str; node_id: str; domain: str; operation: str; status: str; risk_connection: bool
    resource_id: str = ""; preview: dict[str, object] | None = None; result: dict[str, object] | None = None
    error_code: str = ""; error_message: str = ""; approval_request_id: str = ""

def _operation(raw: object) -> NodeSystemManagementOperation:
    """把宿主返回的原始结果归一化为 ``NodeSystemManagementOperation``。

    Args:
        raw: 网关返回的操作对象或映射。

    Returns:
        归一化后的系统管理操作对象。

    Raises:
        TypeError: 返回结果不是操作对象或映射时抛出。
    """
    if isinstance(raw, NodeSystemManagementOperation): return raw
    if not isinstance(raw, dict): raise TypeError("宿主返回的节点系统管理任务不符合契约")
    preview = raw.get("preview")
    result = raw.get("result")
    return NodeSystemManagementOperation(
        str(raw["operation_id"]), str(raw["node_uuid"]), str(raw["domain"]), str(raw["operation"]), str(raw["status"]), bool(raw.get("risk_connection")),
        str(raw.get("resource_id") or ""), dict(preview) if isinstance(preview, dict) else {}, dict(result) if isinstance(result, dict) else {},
        str(raw.get("error_code") or ""), str(raw.get("error_message") or ""), str(raw.get("approval_request_id") or ""),
    )

class NodeSystemManagementClient(FixedSystemClient):
    """节点服务与防火墙管理客户端；宿主负责权限、审批与节点通信。"""

    def get_capabilities(self, *, node_id: str) -> NodeSystemManagementCapabilities:
        """读取节点的服务与防火墙管理能力。

        Args:
            node_id: 节点 ID。

        Returns:
            节点能力资料对象。

        Raises:
            TypeError: 宿主返回的能力资料不符合契约时抛出。
        """
        raw = self._dispatch("node_system_management", "capabilities.read", NodeSystemManagementCapabilitiesRequest(str(node_id)))
        if isinstance(raw, NodeSystemManagementCapabilities): return raw
        if not isinstance(raw, dict): raise TypeError("宿主返回的节点能力不符合契约")
        return NodeSystemManagementCapabilities(str(raw["node_id"]), str(raw.get("platform") or "unknown"), str(raw.get("service_backend") or ""), str(raw.get("firewall_backend") or ""), tuple(str(v) for v in raw.get("service_operations", ())), tuple(str(v) for v in raw.get("firewall_capabilities", ())), tuple(str(v) for v in raw.get("reasons", ())))
    def start(self, **kwargs) -> NodeSystemManagementOperation:
        """启动一次服务或防火墙管理操作。

        Args:
            **kwargs: ``NodeSystemManagementStartRequest`` 的字段（node_id、
                domain、operation、idempotency_key 等）。

        Returns:
            已启动的系统管理操作对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _operation(self._dispatch("node_system_management", "operation.start", NodeSystemManagementStartRequest(**kwargs)))
    def get_operation(self, *, node_id: str, operation_id: str) -> NodeSystemManagementOperation:
        """读取单个系统管理操作的当前状态。

        Args:
            node_id: 节点 ID。
            operation_id: 操作 ID。

        Returns:
            系统管理操作对象。

        Raises:
            TypeError: 宿主返回的任务不符合契约时抛出。
        """
        return _operation(self._dispatch("node_system_management", "operation.read", NodeSystemManagementOperationRequest(str(node_id), str(operation_id))))
