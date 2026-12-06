"""结构化节点服务与防火墙系统服务客户端。"""
from __future__ import annotations
from dataclasses import dataclass
from src.plugin_sdk.system._base import FixedSystemClient, SystemGateway

@dataclass(frozen=True)
class NodeSystemManagementCapabilitiesRequest: node_id: str
@dataclass(frozen=True)
class NodeSystemManagementCapabilities:
    node_id: str; platform: str; service_backend: str; firewall_backend: str
    service_operations: tuple[str, ...]; firewall_capabilities: tuple[str, ...]; reasons: tuple[str, ...] = ()
@dataclass(frozen=True)
class NodeSystemManagementStartRequest:
    node_id: str; domain: str; operation: str; idempotency_key: str; resource_id: str = ""; service_ids: tuple[str, ...] = (); rule: dict[str, object] | None = None; preview_operation: str = "create"
@dataclass(frozen=True)
class NodeSystemManagementOperationRequest: node_id: str; operation_id: str
@dataclass(frozen=True)
class NodeSystemManagementOperation:
    operation_id: str; node_id: str; domain: str; operation: str; status: str; risk_connection: bool
    resource_id: str = ""; preview: dict[str, object] | None = None; result: dict[str, object] | None = None
    error_code: str = ""; error_message: str = ""; approval_request_id: str = ""

def _operation(raw: object) -> NodeSystemManagementOperation:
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
    def get_capabilities(self, *, node_id: str) -> NodeSystemManagementCapabilities:
        raw = self._dispatch("node_system_management", "capabilities.read", NodeSystemManagementCapabilitiesRequest(str(node_id)))
        if isinstance(raw, NodeSystemManagementCapabilities): return raw
        if not isinstance(raw, dict): raise TypeError("宿主返回的节点能力不符合契约")
        return NodeSystemManagementCapabilities(str(raw["node_id"]), str(raw.get("platform") or "unknown"), str(raw.get("service_backend") or ""), str(raw.get("firewall_backend") or ""), tuple(str(v) for v in raw.get("service_operations", ())), tuple(str(v) for v in raw.get("firewall_capabilities", ())), tuple(str(v) for v in raw.get("reasons", ())))
    def start(self, **kwargs) -> NodeSystemManagementOperation:
        return _operation(self._dispatch("node_system_management", "operation.start", NodeSystemManagementStartRequest(**kwargs)))
    def get_operation(self, *, node_id: str, operation_id: str) -> NodeSystemManagementOperation:
        return _operation(self._dispatch("node_system_management", "operation.read", NodeSystemManagementOperationRequest(str(node_id), str(operation_id))))
