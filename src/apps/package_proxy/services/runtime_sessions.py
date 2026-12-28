"""中央 pip 代理的 Workspace 租约凭证；不授予 Panel API 权限。"""
from __future__ import annotations

from datetime import timedelta
from urllib.parse import urlsplit
from uuid import UUID

from django.conf import settings
from django.db import DatabaseError
from django.db.models import Exists
from django.utils import timezone
from django.utils.crypto import salted_hmac

from src.apps.core.runtime_control.models import RuntimeLease, RuntimeLeaseState
from src.apps.package_proxy.models import PipSession, SourceGroup
from src.apps.package_proxy.services.sessions import _digest
from src.apps.plugin.models import PluginRuntimePackageGrant

PREFIX = "runtime-pip:"
SECRET_PREFIX = "resource-secret://package-proxy/"
MOUNT_PATH = "/run/secrets/workspace-pip-netrc"


def runtime_session_active(session: PipSession) -> bool:
    """每次请求都校验真实租约（包括释放、过期、迁移及新 epoch）。"""
    owner = session.plugin_id
    if not owner or not session.task_id.startswith(PREFIX):
        return False
    try:
        lease_id = UUID(session.task_id.removeprefix(PREFIX))
    except ValueError:
        return False
    # A live host grant and exact lease must both hold. Embed the grant in
    # the existing lease SQL query so a pip request adds no round trip.
    try:
        return RuntimeLease.objects.filter(
            Exists(PluginRuntimePackageGrant.objects.filter(owner_plugin_id=owner)),
            pk=lease_id, state=RuntimeLeaseState.ACTIVE, expires_at__gt=timezone.now(),
            placement__owner_plugin_id=owner, placement__is_current=True,
        ).exists()
    except DatabaseError:
        return False


def resolve_runtime_pip_netrc(*, item, lease, spec, owner: str, request_id: str) -> bytes:
    """从冻结的 RuntimeSpec 和当前租约生成专用只读 netrc；重试不换令牌。"""
    url = urlsplit(dict(spec.environment).get("SM_PANEL_PUBLIC_URL", ""))
    mode = dict(spec.plugin_environment)
    if (type(owner) is not str or not owner or lease.placement.owner_plugin_id != owner
        or not PluginRuntimePackageGrant.objects.filter(owner_plugin_id=owner).exists()
        or lease.resource_id != UUID(spec.resource_id) or lease.state != RuntimeLeaseState.ACQUIRING
        or item.secret_ref != SECRET_PREFIX + request_id or item.mount_path != MOUNT_PATH or item.mode != 0o400
        or mode.get("SM_WORKSPACE_ENV_PREVIEW") or mode.get("SM_WORKSPACE_RECOVERY_LIMIT_BYTES")
        or spec.network.dns_policy != "allowlist" or url.scheme != "https" or not url.hostname
        or url.hostname not in spec.network.allowed_hosts or (url.port or 443) not in spec.network.allowed_ports):
        raise ValueError("Invalid workspace pip runtime binding")
    # 不依赖公网镜像自动降级；未配置默认源组仍可打开 IDE，但 pip 明确认证失败。
    group = SourceGroup.objects.filter(enabled=True, is_default=True).first()
    if group is None:
        return b"# Tenon central pip proxy unavailable: no enabled default source group\n"
    token = salted_hmac("tenon-workspace-pip-v1", str(lease.id), secret=settings.SECRET_KEY,
                        algorithm="sha256").hexdigest()
    now = timezone.now()
    # 专用凭证没有独立续期权；长工作区仍受每次请求的真实短租约约束。
    # 其绝对期限由冻结 RuntimeSpec (最长7天) 决定，普通 PipSession TTL 不变。
    expiry = lease.issued_at + timedelta(seconds=spec.resources.max_runtime_seconds)
    if expiry <= now:
        raise ValueError("Workspace pip lease expired")
    row, _ = PipSession.objects.get_or_create(token_digest=_digest(token), defaults={
        "actor_id": str(spec.owner_user_id), "task_id": PREFIX + str(lease.id), "group": group,
        # PipSession.project_id 对应 PyPI 包名，不是训练项目 UUID。
        "project_id": "", "plugin_id": owner, "operations": ["files", "index"], "expires_at": expiry,
    })
    if (row.revoked_at is not None or row.group_id != group.pk or row.task_id != PREFIX + str(lease.id)
        or row.actor_id != str(spec.owner_user_id) or row.plugin_id != owner or row.expires_at <= now):
        raise ValueError("Workspace pip session is unavailable")
    return f"machine {url.hostname} login pip password {token}\n".encode("ascii")
