"""运行时网关票据：基于活跃租约签发短期 ML-DSA-87 签名票据。"""

from __future__ import annotations

import secrets
import re
import uuid
from collections.abc import Callable
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives.serialization import load_pem_private_key
from django.conf import settings
from django.utils import timezone

from .gateway_tickets import GatewayTicketIssuer
from .models import RuntimeLeaseState, RuntimeLease


class RuntimeTicketError(RuntimeError):
    """运行时票据签发前置条件不满足。"""
    pass


_OWNER_PLUGIN_ID = re.compile(r"^[a-z0-9][a-z0-9._-]{0,99}$")
_ROUTE_NAMESPACE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")


def load_ticket_private_key(path: str | Path):
    """加载并校验票据私钥：常规文件、大小受限且必须为 ML-DSA-87 私钥。"""
    candidate = Path(path)
    if not candidate.is_file() or candidate.is_symlink():
        raise ValueError("Runtime ticket private key must be a regular file")
    if candidate.stat().st_size > 32 * 1024:
        raise ValueError("Runtime ticket private key exceeds the hard size limit")
    try:
        key = load_pem_private_key(candidate.read_bytes(), password=None)
    except (TypeError, ValueError) as error:
        raise ValueError("Runtime ticket private key is invalid") from error
    from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA87PrivateKey

    if not isinstance(key, MLDSA87PrivateKey):
        raise ValueError("Runtime ticket private key must be ML-DSA-87")
    return key


class RuntimeTicketService:
    """运行时票据服务：校验租约有效性并签发网关访问票据。"""

    def __init__(
        self,
        *,
        issuer: GatewayTicketIssuer,
        clock: Callable[[], datetime] = timezone.now,
    ) -> None:
        """初始化票据签发器与可注入时钟。"""
        self._issuer = issuer
        self._clock = clock

    def issue(
        self,
        *,
        owner_plugin_id: str,
        resource_id: str,
        user_id: int,
        scopes: tuple[str, ...] = ("ide.connect",),
        route_namespace: str | None = None,
    ) -> dict[str, object]:
        """为活跃租约对应的资源签发短期网关票据。"""
        if (
            not isinstance(owner_plugin_id, str)
            or not _OWNER_PLUGIN_ID.fullmatch(owner_plugin_id)
        ):
            raise ValueError("Runtime ticket owner_plugin_id is invalid")
        resource = self._uuid(resource_id)
        if isinstance(user_id, bool) or not isinstance(user_id, int) or user_id < 1:
            raise ValueError("Runtime ticket user_id is invalid")
        if scopes != ("ide.connect",):
            raise ValueError("Runtime ticket scope is invalid")
        if route_namespace is not None and not _ROUTE_NAMESPACE.fullmatch(route_namespace):
            raise ValueError("Runtime ticket route_namespace is invalid")
        now = self._clock()
        if not isinstance(now, datetime):
            raise ValueError("Runtime ticket clock is invalid")
        lease = RuntimeLease.objects.select_related("placement").filter(
            resource_id=resource,
            state=RuntimeLeaseState.ACTIVE,
            expires_at__gt=now,
            placement__is_current=True,
        ).order_by("-fencing_epoch").first()
        if lease is None:
            raise RuntimeTicketError("Runtime lease is not active")
        if lease.placement.owner_plugin_id != owner_plugin_id:
            raise PermissionError("Runtime owner differs")
        if (
            lease.placement_version != lease.placement.version
            or lease.host_id != lease.placement.host_id
        ):
            raise RuntimeTicketError("Runtime placement is stale")
        issued_at = int(now.timestamp())
        expires_at = min(issued_at + 59, int(lease.expires_at.timestamp()))
        if expires_at <= issued_at:
            raise RuntimeTicketError(
                "Runtime lease expires before a ticket can be issued"
            )
        claims = {
            "schema_version": 1,
            "aud": "resource-gateway",
            "iat": issued_at,
            "nbf": issued_at - 1,
            "exp": expires_at,
            "ticket_id": str(uuid.uuid4()),
            "nonce": secrets.token_urlsafe(24),
            "resource_id": resource,
            "user_id": user_id,
            "lease_id": str(lease.id),
            "fencing_epoch": int(lease.fencing_epoch),
            "placement_version": int(lease.placement_version),
            "route_version": int(lease.fencing_epoch),
            "scopes": list(scopes),
        }
        if route_namespace is not None:
            claims["route_namespace"] = route_namespace
        return {
            "ticket": self._issuer.issue(claims),
            "resource_id": resource,
            "expires_at": expires_at,
        }

    @staticmethod
    def _uuid(value: object) -> str:
        """校验并返回规范小写 UUID 字符串。"""
        try:
            normalized = str(uuid.UUID(str(value)))
        except (AttributeError, TypeError, ValueError) as error:
            raise ValueError("resource_id must be a UUID") from error
        if normalized != value:
            raise ValueError("resource_id must be canonical")
        return normalized


def default_runtime_ticket_service() -> RuntimeTicketService:
    """按系统设置构建默认运行时票据服务。"""
    key_id = str(settings.RUNTIME_TICKET_KEY_ID)
    private_key_file = str(settings.RUNTIME_TICKET_PRIVATE_KEY_FILE)
    return RuntimeTicketService(
        issuer=GatewayTicketIssuer(
            key_id,
            load_ticket_private_key(private_key_file),
        ),
    )


__all__ = [
    "RuntimeTicketError",
    "RuntimeTicketService",
    "default_runtime_ticket_service",
    "load_ticket_private_key",
]
