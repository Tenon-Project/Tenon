"""插件 SDK 网关转发能力：冻结 DTO、目标联合类型、资源授权契约与客户端门面。"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Protocol, TypeAlias


_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,180}$")
_SERVICE_RE = re.compile(r"^[a-z][a-z0-9_-]{0,62}$")
_BINDING_RE = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_IDEMPOTENCY_KEY_RE = re.compile(r"^[A-Za-z0-9_.:/-]{1,128}$")

VALID_ROUTE_STATES = frozenset({"pending", "active", "failed", "revoked", "expired"})
VALID_ENDPOINT_STATUSES = frozenset({"pending", "ready", "revoked", "expired"})
VALID_ROUTE_AVAILABILITIES = frozenset({
    "ready",
    "syncing",
    "node_offline",
    "endpoint_revoked",
    "outage_degraded",
    "unavailable",
})


class _CapabilityCaller(Protocol):
    """能力调用网关最小协议。"""

    def call(self, operation: str, *args: object, **kwargs: object) -> object:
        """向宿主发起同步能力调用。"""


def _require_clean_str(value: object, field_name: str, *, max_length: int = 180) -> str:
    """校验非空、无首尾空白且不超过长度上限的字符串。"""
    if type(value) is not str:
        raise ValueError(f"{field_name} 必须是字符串")
    cleaned = value.strip()
    if not cleaned or cleaned != value or len(cleaned) > max_length:
        raise ValueError(f"{field_name} 非法或超出长度限制")
    return cleaned


def _require_positive_int(value: object, field_name: str) -> int:
    """校验正整数（拒绝布尔值）。"""
    if type(value) is not int or isinstance(value, bool) or value < 1:
        raise ValueError(f"{field_name} 必须是正整数")
    return value


def _require_non_negative_int(value: object, field_name: str) -> int:
    """校验非负整数（拒绝布尔值）。"""
    if type(value) is not int or isinstance(value, bool) or value < 0:
        raise ValueError(f"{field_name} 必须是非负整数")
    return value


@dataclass(frozen=True, slots=True)
class ManagedTarget:
    """引用宿主或节点可信启动器已登记的受管运行时端口。"""

    runtime_ref: str
    port_name: str

    def __post_init__(self) -> None:
        """校验受管运行时引用与端口名。"""
        _require_clean_str(self.runtime_ref, "ManagedTarget.runtime_ref", max_length=180)
        _require_clean_str(self.port_name, "ManagedTarget.port_name", max_length=64)

    def to_payload(self) -> dict[str, object]:
        """序列化为封闭字典载荷。"""
        return {
            "kind": "managed",
            "runtime_ref": self.runtime_ref,
            "port_name": self.port_name,
        }


@dataclass(frozen=True, slots=True)
class GrantedTarget:
    """引用管理员策略显式批准的外部或节点本机地址与端口。"""

    host: str
    port: int
    node_ref: str | None = None

    def __post_init__(self) -> None:
        """校验主机名、端口号与可选节点引用。"""
        host = _require_clean_str(self.host, "GrantedTarget.host", max_length=253)
        if "/" in host or " " in host or "@" in host:
            raise ValueError("GrantedTarget.host 不能包含路径、空白或凭据")
        port = _require_positive_int(self.port, "GrantedTarget.port")
        if port > 65535:
            raise ValueError("GrantedTarget.port 必须在 1..65535 之间")
        if self.node_ref is not None:
            _require_clean_str(self.node_ref, "GrantedTarget.node_ref", max_length=64)

    def to_payload(self) -> dict[str, object]:
        """序列化为封闭字典载荷。"""
        return {
            "kind": "grant",
            "host": self.host,
            "port": self.port,
            "node_ref": self.node_ref,
        }


GatewayTarget: TypeAlias = ManagedTarget | GrantedTarget


@dataclass(frozen=True, slots=True)
class EndpointRef:
    """宿主签发的不透明端点引用。"""

    id: str
    generation: int
    expires_at: str | None = None
    status: str = "ready"

    def __post_init__(self) -> None:
        """校验端点 ID、代次与状态枚举。"""
        _require_clean_str(self.id, "EndpointRef.id", max_length=64)
        _require_positive_int(self.generation, "EndpointRef.generation")
        if self.expires_at is not None:
            _require_clean_str(self.expires_at, "EndpointRef.expires_at", max_length=64)
        if type(self.status) is not str or self.status not in VALID_ENDPOINT_STATUSES:
            raise ValueError(f"EndpointRef.status 非法: {self.status!r}")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, object]) -> EndpointRef:
        """从宿主返回的封闭映射构造 EndpointRef。"""
        allowed = {"id", "generation", "expires_at", "status"}
        unknown = set(raw.keys()) - allowed
        if unknown:
            raise ValueError(f"EndpointRef 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}")
        expires_raw = raw.get("expires_at")
        status_raw = raw.get("status", "ready")
        return cls(
            id=str(raw["id"]),
            generation=int(raw["generation"]) if type(raw.get("generation")) is int else -1,
            expires_at=str(expires_raw) if type(expires_raw) is str else (None if expires_raw is None else ""),
            status=str(status_raw) if type(status_raw) is str else "",
        )


@dataclass(frozen=True, slots=True)
class Route:
    """网关路由注册、更新、续期与撤销的返回快照。"""

    id: str
    version: int
    lease_id: str | None
    expires_at: str | None
    url: str
    status: str
    revision: int

    def __post_init__(self) -> None:
        """校验路由核心标识、版本、状态与修订号。"""
        _require_clean_str(self.id, "Route.id", max_length=64)
        _require_positive_int(self.version, "Route.version")
        if self.lease_id is not None:
            _require_clean_str(self.lease_id, "Route.lease_id", max_length=64)
        if self.expires_at is not None:
            _require_clean_str(self.expires_at, "Route.expires_at", max_length=64)
        _require_clean_str(self.url, "Route.url", max_length=1024)
        if type(self.status) is not str or self.status not in VALID_ROUTE_STATES:
            raise ValueError(f"Route.status 非法: {self.status!r}")
        _require_positive_int(self.revision, "Route.revision")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, object]) -> Route:
        """从宿主返回的封闭映射构造 Route。"""
        allowed = {"id", "version", "lease_id", "expires_at", "url", "status", "revision"}
        unknown = set(raw.keys()) - allowed
        if unknown:
            raise ValueError(f"Route 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}")
        lease_raw = raw.get("lease_id")
        expires_raw = raw.get("expires_at")
        return cls(
            id=str(raw["id"]),
            version=int(raw["version"]) if type(raw.get("version")) is int else -1,
            lease_id=str(lease_raw) if type(lease_raw) is str else (None if lease_raw is None else ""),
            expires_at=str(expires_raw) if type(expires_raw) is str else (None if expires_raw is None else ""),
            url=str(raw["url"]) if type(raw.get("url")) is str else "",
            status=str(raw["status"]) if type(raw.get("status")) is str else "",
            revision=int(raw["revision"]) if type(raw.get("revision")) is int else -1,
        )


@dataclass(frozen=True, slots=True)
class RouteStatus:
    """路由完整运行态（含副本同步进度、可用性与脱敏错误码）。"""

    id: str
    version: int
    lease_id: str | None
    expires_at: str | None
    url: str
    status: str
    revision: int
    applied_replicas: int
    required_replicas: int
    availability: str
    error_code: str | None = None

    def __post_init__(self) -> None:
        """校验路由运行态与副本计数字段。"""
        _require_clean_str(self.id, "RouteStatus.id", max_length=64)
        _require_positive_int(self.version, "RouteStatus.version")
        if self.lease_id is not None:
            _require_clean_str(self.lease_id, "RouteStatus.lease_id", max_length=64)
        if self.expires_at is not None:
            _require_clean_str(self.expires_at, "RouteStatus.expires_at", max_length=64)
        _require_clean_str(self.url, "RouteStatus.url", max_length=1024)
        if type(self.status) is not str or self.status not in VALID_ROUTE_STATES:
            raise ValueError(f"RouteStatus.status 非法: {self.status!r}")
        _require_positive_int(self.revision, "RouteStatus.revision")
        _require_non_negative_int(self.applied_replicas, "RouteStatus.applied_replicas")
        _require_non_negative_int(self.required_replicas, "RouteStatus.required_replicas")
        if type(self.availability) is not str or self.availability not in VALID_ROUTE_AVAILABILITIES:
            raise ValueError(f"RouteStatus.availability 非法: {self.availability!r}")
        if self.error_code is not None:
            _require_clean_str(self.error_code, "RouteStatus.error_code", max_length=64)

    @classmethod
    def from_mapping(cls, raw: Mapping[str, object]) -> RouteStatus:
        """从宿主返回的封闭映射构造 RouteStatus。"""
        allowed = {
            "id",
            "version",
            "lease_id",
            "expires_at",
            "url",
            "status",
            "revision",
            "applied_replicas",
            "required_replicas",
            "availability",
            "error_code",
        }
        unknown = set(raw.keys()) - allowed
        if unknown:
            raise ValueError(f"RouteStatus 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}")
        lease_raw = raw.get("lease_id")
        expires_raw = raw.get("expires_at")
        error_raw = raw.get("error_code")
        return cls(
            id=str(raw["id"]),
            version=int(raw["version"]) if type(raw.get("version")) is int else -1,
            lease_id=str(lease_raw) if type(lease_raw) is str else (None if lease_raw is None else ""),
            expires_at=str(expires_raw) if type(expires_raw) is str else (None if expires_raw is None else ""),
            url=str(raw["url"]) if type(raw.get("url")) is str else "",
            status=str(raw["status"]) if type(raw.get("status")) is str else "",
            revision=int(raw["revision"]) if type(raw.get("revision")) is int else -1,
            applied_replicas=int(raw["applied_replicas"]) if type(raw.get("applied_replicas")) is int else -1,
            required_replicas=int(raw["required_replicas"]) if type(raw.get("required_replicas")) is int else -1,
            availability=str(raw["availability"]) if type(raw.get("availability")) is str else "",
            error_code=str(error_raw) if type(error_raw) is str else (None if error_raw is None else ""),
        )


@dataclass(frozen=True, slots=True)
class GrantEpoch:
    """资源授权代次推进结果。"""

    service: str
    resource_id: str
    subject_id: str
    epoch: int
    revision: int

    def __post_init__(self) -> None:
        """校验授权代次字段。"""
        _require_clean_str(self.service, "GrantEpoch.service", max_length=64)
        _require_clean_str(self.resource_id, "GrantEpoch.resource_id", max_length=180)
        _require_clean_str(self.subject_id, "GrantEpoch.subject_id", max_length=128)
        _require_positive_int(self.epoch, "GrantEpoch.epoch")
        _require_positive_int(self.revision, "GrantEpoch.revision")

    @classmethod
    def from_mapping(cls, raw: Mapping[str, object]) -> GrantEpoch:
        """从宿主返回的封闭映射构造 GrantEpoch。"""
        allowed = {"service", "resource_id", "subject_id", "epoch", "revision"}
        unknown = set(raw.keys()) - allowed
        if unknown:
            raise ValueError(f"GrantEpoch 包含未知字段: {', '.join(sorted(str(k) for k in unknown))}")
        return cls(
            service=str(raw["service"]) if type(raw.get("service")) is str else "",
            resource_id=str(raw["resource_id"]) if type(raw.get("resource_id")) is str else "",
            subject_id=str(raw["subject_id"]) if type(raw.get("subject_id")) is str else "",
            epoch=int(raw["epoch"]) if type(raw.get("epoch")) is int else -1,
            revision=int(raw["revision"]) if type(raw.get("revision")) is int else -1,
        )


@dataclass(frozen=True, slots=True)
class VerifiedPrincipal:
    """宿主经认证传入插件资源授权处理器的可信最终用户身份。"""

    user_id: int
    username: str
    is_superuser: bool = False
    permissions: tuple[str, ...] = ()
    project_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        """校验可信用户身份字段。"""
        _require_positive_int(self.user_id, "VerifiedPrincipal.user_id")
        _require_clean_str(self.username, "VerifiedPrincipal.username", max_length=150)
        if type(self.is_superuser) is not bool:
            raise ValueError("VerifiedPrincipal.is_superuser 必须是布尔值")
        if type(self.permissions) is not tuple or any(type(p) is not str for p in self.permissions):
            raise ValueError("VerifiedPrincipal.permissions 必须是字符串元组")
        if type(self.project_ids) is not tuple or any(type(p) is not str for p in self.project_ids):
            raise ValueError("VerifiedPrincipal.project_ids 必须是字符串元组")


@dataclass(frozen=True, slots=True)
class AccessRequest:
    """宿主从路由反查构造的资源级访问授权请求。"""

    service: str
    resource_id: str
    route_id: str
    action: str = "connect"

    def __post_init__(self) -> None:
        """校验资源授权请求字段。"""
        _require_clean_str(self.service, "AccessRequest.service", max_length=64)
        _require_clean_str(self.resource_id, "AccessRequest.resource_id", max_length=180)
        _require_clean_str(self.route_id, "AccessRequest.route_id", max_length=64)
        if self.action != "connect":
            raise ValueError(f"AccessRequest.action 仅允许 connect: {self.action!r}")


@dataclass(frozen=True, slots=True)
class AccessDecision:
    """插件资源授权处理器返回的封闭决策对象。"""

    allow: bool
    expires_at: datetime | str | None = None

    def __post_init__(self) -> None:
        """校验决策布尔值与可选的更短截止时间。"""
        if type(self.allow) is not bool:
            raise ValueError("AccessDecision.allow 必须是布尔值")
        if self.expires_at is not None and not isinstance(self.expires_at, (datetime, str)):
            raise ValueError("AccessDecision.expires_at 必须是 datetime、ISO 字符串或 None")
        if type(self.expires_at) is str and not self.expires_at.strip():
            raise ValueError("AccessDecision.expires_at 不能为空字符串")


def _validate_service(service: str) -> str:
    """校验网关服务名。"""
    cleaned = _require_clean_str(service, "service", max_length=64)
    if not _SERVICE_RE.fullmatch(cleaned):
        raise ValueError(f"service 格式非法: {service!r}")
    return cleaned


def _validate_resource_id(resource_id: str) -> str:
    """校验资源引用 ID。"""
    cleaned = _require_clean_str(resource_id, "resource_id", max_length=180)
    if not _IDENTIFIER_RE.fullmatch(cleaned):
        raise ValueError(f"resource_id 格式非法: {resource_id!r}")
    return cleaned


def _validate_idempotency_key(idempotency_key: str) -> str:
    """校验幂等请求键。"""
    cleaned = _require_clean_str(idempotency_key, "idempotency_key", max_length=128)
    if not _IDEMPOTENCY_KEY_RE.fullmatch(cleaned):
        raise ValueError(f"idempotency_key 格式非法: {idempotency_key!r}")
    return cleaned


def _extract_endpoint_id(endpoint_ref: EndpointRef | str) -> str:
    """提取并校验端点引用 ID。"""
    if isinstance(endpoint_ref, EndpointRef):
        return endpoint_ref.id
    return _require_clean_str(endpoint_ref, "endpoint_ref", max_length=64)


class GatewayClient:
    """挂载在 ``ctx.gateway`` 上的插件网关路由与授权客户端。"""

    def __init__(self, gateway: _CapabilityCaller) -> None:
        """绑定宿主能力网关。"""
        self._gateway = gateway

    def resolve_endpoint(
        self,
        *,
        service: str,
        resource_id: str,
        binding: str,
        target: GatewayTarget,
        idempotency_key: str,
    ) -> EndpointRef:
        """将受管运行时端口或管理员授权地址解析为不透明端点引用。"""
        clean_service = _validate_service(service)
        clean_resource = _validate_resource_id(resource_id)
        clean_binding = _require_clean_str(binding, "binding", max_length=64)
        if not _BINDING_RE.fullmatch(clean_binding):
            raise ValueError(f"binding 格式非法: {binding!r}")
        if not isinstance(target, (ManagedTarget, GrantedTarget)):
            raise ValueError("target 必须是 ManagedTarget 或 GrantedTarget 实例")
        clean_key = _validate_idempotency_key(idempotency_key)
        raw = self._gateway.call(
            "gateway.routes.resolve_endpoint",
            {
                "service": clean_service,
                "resource_id": clean_resource,
                "binding": clean_binding,
                "target": target.to_payload(),
                "idempotency_key": clean_key,
            },
        )
        if isinstance(raw, EndpointRef):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("宿主返回的 EndpointRef 类型非法")
        return EndpointRef.from_mapping(raw)

    def register(
        self,
        *,
        service: str,
        resource_id: str,
        endpoint_ref: EndpointRef | str,
        ttl_seconds: int,
        idempotency_key: str,
    ) -> Route:
        """为动态服务资源注册转发入口与租约。"""
        clean_service = _validate_service(service)
        clean_resource = _validate_resource_id(resource_id)
        endpoint_id = _extract_endpoint_id(endpoint_ref)
        ttl = _require_positive_int(ttl_seconds, "ttl_seconds")
        clean_key = _validate_idempotency_key(idempotency_key)
        raw = self._gateway.call(
            "gateway.routes.register",
            {
                "service": clean_service,
                "resource_id": clean_resource,
                "endpoint_ref": endpoint_id,
                "ttl_seconds": ttl,
                "idempotency_key": clean_key,
            },
        )
        if isinstance(raw, Route):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("宿主返回的 Route 类型非法")
        return Route.from_mapping(raw)

    def update(
        self,
        route_id: str,
        *,
        expected_version: int,
        endpoint_ref: EndpointRef | str,
        idempotency_key: str,
    ) -> Route:
        """按期望版本替换路由绑定的端点并换发新租约。"""
        clean_route_id = _require_clean_str(route_id, "route_id", max_length=64)
        version = _require_positive_int(expected_version, "expected_version")
        endpoint_id = _extract_endpoint_id(endpoint_ref)
        clean_key = _validate_idempotency_key(idempotency_key)
        raw = self._gateway.call(
            "gateway.routes.update",
            {
                "route_id": clean_route_id,
                "expected_version": version,
                "endpoint_ref": endpoint_id,
                "idempotency_key": clean_key,
            },
        )
        if isinstance(raw, Route):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("宿主返回的 Route 类型非法")
        return Route.from_mapping(raw)

    def renew(
        self,
        route_id: str,
        *,
        expected_version: int,
        lease_id: str,
        ttl_seconds: int,
        idempotency_key: str,
    ) -> Route:
        """按期望版本与租约 ID 延长路由有效期（不递增路由版本）。"""
        clean_route_id = _require_clean_str(route_id, "route_id", max_length=64)
        version = _require_positive_int(expected_version, "expected_version")
        clean_lease_id = _require_clean_str(lease_id, "lease_id", max_length=64)
        ttl = _require_positive_int(ttl_seconds, "ttl_seconds")
        clean_key = _validate_idempotency_key(idempotency_key)
        raw = self._gateway.call(
            "gateway.routes.renew",
            {
                "route_id": clean_route_id,
                "expected_version": version,
                "lease_id": clean_lease_id,
                "ttl_seconds": ttl,
                "idempotency_key": clean_key,
            },
        )
        if isinstance(raw, Route):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("宿主返回的 Route 类型非法")
        return Route.from_mapping(raw)

    def revoke(
        self,
        route_id: str,
        *,
        expected_version: int,
        idempotency_key: str,
    ) -> Route:
        """按期望版本撤销路由并触发网关断连。"""
        clean_route_id = _require_clean_str(route_id, "route_id", max_length=64)
        version = _require_positive_int(expected_version, "expected_version")
        clean_key = _validate_idempotency_key(idempotency_key)
        raw = self._gateway.call(
            "gateway.routes.revoke",
            {
                "route_id": clean_route_id,
                "expected_version": version,
                "idempotency_key": clean_key,
            },
        )
        if isinstance(raw, Route):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("宿主返回的 Route 类型非法")
        return Route.from_mapping(raw)

    def get_status(self, route_id: str) -> RouteStatus:
        """查询路由的当前发布状态、副本确认水位与可用性。"""
        clean_route_id = _require_clean_str(route_id, "route_id", max_length=64)
        raw = self._gateway.call(
            "gateway.routes.get_status",
            {"route_id": clean_route_id},
        )
        if isinstance(raw, RouteStatus):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("宿主返回的 RouteStatus 类型非法")
        return RouteStatus.from_mapping(raw)

    def revoke_access(
        self,
        *,
        service: str,
        resource_id: str,
        subject_id: str,
        idempotency_key: str,
    ) -> GrantEpoch:
        """撤销指定主体（或 ``*`` 全部主体）对本插件资源的网关访问会话。"""
        clean_service = _validate_service(service)
        clean_resource = _validate_resource_id(resource_id)
        clean_subject = _require_clean_str(subject_id, "subject_id", max_length=128)
        clean_key = _validate_idempotency_key(idempotency_key)
        raw = self._gateway.call(
            "gateway.routes.revoke_access",
            {
                "service": clean_service,
                "resource_id": clean_resource,
                "subject_id": clean_subject,
                "idempotency_key": clean_key,
            },
        )
        if isinstance(raw, GrantEpoch):
            return raw
        if not isinstance(raw, Mapping):
            raise ValueError("宿主返回的 GrantEpoch 类型非法")
        return GrantEpoch.from_mapping(raw)


__all__ = [
    "AccessDecision",
    "AccessRequest",
    "EndpointRef",
    "GatewayClient",
    "GatewayTarget",
    "GrantEpoch",
    "GrantedTarget",
    "ManagedTarget",
    "Route",
    "RouteStatus",
    "VALID_ENDPOINT_STATUSES",
    "VALID_ROUTE_AVAILABILITIES",
    "VALID_ROUTE_STATES",
    "VerifiedPrincipal",
]
