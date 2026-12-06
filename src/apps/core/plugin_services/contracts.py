"""主系统向插件公开的、显式注册的服务契约。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Literal


ServiceEffect = Literal["read", "write"]
AuditLevel = Literal["none", "sensitive_read", "write"]
InvocationSource = Literal["http", "websocket", "worker", "scheduler", "event", "plugin_api"]


def _service_name(value: str, *, field: str) -> str:
    name = str(value or "").strip()
    if not name or "*" in name:
        raise ValueError(f"{field} 无效")
    return name


@dataclass(slots=True)
class PluginInvocationIdentity:
    """仅由宿主创建的调用身份，插件请求不得自行携带这些字段。"""

    caller_plugin_id: str
    final_user_id: int | None
    project_ids: tuple[str, ...]
    invocation_id: str
    source: InvocationSource
    delegation_id: str = ""

    def __post_init__(self):
        self.caller_plugin_id = _service_name(self.caller_plugin_id, field="caller_plugin_id")
        if self.final_user_id is not None:
            self.final_user_id = int(self.final_user_id)
        self.project_ids = tuple(str(item) for item in self.project_ids)
        self.invocation_id = _service_name(self.invocation_id, field="invocation_id")
        if self.source not in {"http", "websocket", "worker", "scheduler", "event", "plugin_api"}:
            raise ValueError("source 无效")


@dataclass(slots=True)
class SystemOperationGrant:
    service: str
    operation: str
    purpose: str

    def __post_init__(self):
        self.service = _service_name(self.service, field="service")
        self.operation = _service_name(self.operation, field="operation")
        purpose = str(self.purpose or "").strip()
        if not purpose:
            raise ValueError("系统服务授权必须声明用途")
        self.purpose = purpose

    @property
    def approval_id(self) -> str:
        return f"system:{self.service}:{self.operation}"


@dataclass(slots=True)
class SystemOperationSpec:
    name: str
    request_type: type
    response_type: type
    handler: Callable[[PluginInvocationIdentity, object], object]
    effect: ServiceEffect
    audit: AuditLevel = "none"
    max_calls: int = 60
    window_seconds: int = 10
    requires_delegation: bool = False

    def __post_init__(self):
        self.name = _service_name(self.name, field="operation")
        if not isinstance(self.request_type, type) or not isinstance(self.response_type, type):
            raise TypeError("系统服务请求和响应必须为类型")
        if not callable(self.handler):
            raise TypeError("系统服务 handler 必须可调用")
        if self.effect not in {"read", "write"}:
            raise ValueError("系统服务 effect 无效")
        if self.audit not in {"none", "sensitive_read", "write"}:
            raise ValueError("系统服务 audit 无效")
        if self.effect == "write" and self.audit != "write":
            raise ValueError("系统服务写入操作必须声明 write 审计")
        if int(self.max_calls) < 1 or int(self.window_seconds) < 1:
            raise ValueError("系统服务速率限制必须为正数")
        if type(self.requires_delegation) is not bool:
            raise TypeError("requires_delegation 必须是 bool")
        self.max_calls = int(self.max_calls)
        self.window_seconds = int(self.window_seconds)


@dataclass(slots=True)
class SystemServiceSpec:
    name: str
    operations: tuple[SystemOperationSpec, ...]

    def __post_init__(self):
        self.name = _service_name(self.name, field="service")
        operations = tuple(self.operations)
        if not operations or any(not isinstance(item, SystemOperationSpec) for item in operations):
            raise ValueError("系统服务必须声明至少一个有效操作")
        self.operations = operations


@dataclass(slots=True)
class SystemServiceAuditRecord:
    identity: PluginInvocationIdentity
    service: str
    operation: str
    effect: ServiceEffect
    level: AuditLevel
