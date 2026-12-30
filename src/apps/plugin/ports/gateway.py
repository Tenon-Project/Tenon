"""插件网关转发宿主端口契约与冻结 DTO。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol

from src.plugin_sdk.gateway import (
    EndpointRef,
    GatewayTarget,
    GrantEpoch,
    Route,
    RouteStatus,
)


@dataclass(frozen=True, slots=True)
class EndpointAttestation:
    """来自可信启动器（节点容器运行时或宿主进程监管器）的端点归属证明。"""

    owner_plugin_id: str
    service: str
    resource_id: str
    binding: str
    transport: str
    instance_id: str
    generation: int
    binding_ref: str
    scheme: str = "http"
    target_host: str = "127.0.0.1"
    target_port: int = 0
    node_uuid: str | None = None
    host_instance_id: str | None = None
    placement_version: int | None = None
    port_name: str = ""
    expires_at: datetime | None = None

    def __post_init__(self) -> None:
        """校验可信端点证明的必填字段与类型边界。"""
        for field_name, value in (
            ("owner_plugin_id", self.owner_plugin_id),
            ("service", self.service),
            ("resource_id", self.resource_id),
            ("binding", self.binding),
            ("transport", self.transport),
            ("instance_id", self.instance_id),
            ("binding_ref", self.binding_ref),
            ("scheme", self.scheme),
        ):
            if type(value) is not str or not value.strip():
                raise ValueError(f"EndpointAttestation.{field_name} 不能为空")
        if self.transport not in {"direct", "node"}:
            raise ValueError(f"EndpointAttestation.transport 非法: {self.transport!r}")
        if self.scheme not in {"http", "https"}:
            raise ValueError(f"EndpointAttestation.scheme 非法: {self.scheme!r}")
        if type(self.generation) is not int or isinstance(self.generation, bool) or self.generation < 1:
            raise ValueError("EndpointAttestation.generation 必须是正整数")
        if type(self.target_port) is not int or isinstance(self.target_port, bool) or not 1 <= self.target_port <= 65535:
            raise ValueError("EndpointAttestation.target_port 必须在 1..65535 之间")
        if self.transport == "node" and (type(self.node_uuid) is not str or not self.node_uuid.strip()):
            raise ValueError("node 传输端点证明必须包含 node_uuid")


@dataclass(frozen=True, slots=True)
class GatewayResolveEndpointCommand:
    """宿主端口端点解析命令。"""

    plugin_id: str
    service: str
    resource_id: str
    binding: str
    target: GatewayTarget
    idempotency_key: str
    actor_user_id: int | None = None


@dataclass(frozen=True, slots=True)
class GatewayRegisterRouteCommand:
    """宿主端口动态路由注册命令。"""

    plugin_id: str
    service: str
    resource_id: str
    endpoint_id: str
    ttl_seconds: int
    idempotency_key: str
    actor_user_id: int | None = None


@dataclass(frozen=True, slots=True)
class GatewayUpdateRouteCommand:
    """宿主端口路由端点切换命令。"""

    plugin_id: str
    route_id: str
    expected_version: int
    endpoint_id: str
    idempotency_key: str
    actor_user_id: int | None = None


@dataclass(frozen=True, slots=True)
class GatewayRenewRouteCommand:
    """宿主端口路由租约续期命令。"""

    plugin_id: str
    route_id: str
    expected_version: int
    lease_id: str
    ttl_seconds: int
    idempotency_key: str
    actor_user_id: int | None = None


@dataclass(frozen=True, slots=True)
class GatewayRevokeRouteCommand:
    """宿主端口路由撤销命令。"""

    plugin_id: str
    route_id: str
    expected_version: int
    idempotency_key: str
    actor_user_id: int | None = None


@dataclass(frozen=True, slots=True)
class GatewayGetRouteStatusQuery:
    """宿主端口路由状态查询。"""

    plugin_id: str
    route_id: str


@dataclass(frozen=True, slots=True)
class GatewayRevokeAccessCommand:
    """宿主端口主体级资源授权撤销命令。"""

    plugin_id: str
    service: str
    resource_id: str
    subject_id: str
    idempotency_key: str
    actor_user_id: int | None = None


class GatewayPort(Protocol):
    """插件网关转发宿主端口协议。"""

    def bind_endpoint(self, attestation: EndpointAttestation) -> EndpointRef:
        """登记来自可信启动器的受管端点绑定。"""

    def invalidate_endpoint(self, instance_id: str, generation: int, *, node_uuid: str | None = None) -> int:
        """使指定实例与代次的端点及关联路由立即失效。"""

    def resolve_endpoint(self, command: GatewayResolveEndpointCommand) -> EndpointRef:
        """为当前插件解析受管或管理员授权的上游端点引用。"""

    def register(self, command: GatewayRegisterRouteCommand) -> Route:
        """注册新的动态路由实例。"""

    def update(self, command: GatewayUpdateRouteCommand) -> Route:
        """按期望版本替换路由绑定的端点并换发新租约。"""

    def renew(self, command: GatewayRenewRouteCommand) -> Route:
        """按期望版本与租约 ID 延长路由有效期。"""

    def revoke(self, command: GatewayRevokeRouteCommand) -> Route:
        """按期望版本撤销路由并释放入口占用。"""

    def get_status(self, query: GatewayGetRouteStatusQuery) -> RouteStatus:
        """查询本插件路由的发布状态、副本同步进度与可用性。"""

    def revoke_access(self, command: GatewayRevokeAccessCommand) -> GrantEpoch:
        """提高本插件指定资源与主体的授权代次以使既有会话断连。"""


__all__ = [
    "EndpointAttestation",
    "GatewayGetRouteStatusQuery",
    "GatewayPort",
    "GatewayRegisterRouteCommand",
    "GatewayRenewRouteCommand",
    "GatewayResolveEndpointCommand",
    "GatewayRevokeAccessCommand",
    "GatewayRevokeRouteCommand",
    "GatewayUpdateRouteCommand",
]
