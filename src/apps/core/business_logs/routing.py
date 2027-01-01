"""全局日志后端路由快照、初始化与跨进程版本失效。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import threading
import time
import uuid

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone as dj_timezone

from src.apps.core.business_logs.models import LogBackendProfile, LogRouting

DEFAULT_DJANGO_PROFILE_ID = uuid.UUID("00000000-0000-4000-8000-000000000000")
CACHE_KEY_ROUTING_SNAPSHOT = "sm:business_logs:routing:v1"
CACHE_TTL_ROUTING_SNAPSHOT = 30
_LOCAL_CACHE_LOCK = threading.Lock()
_LOCAL_CACHE: tuple[float, "RoutingSnapshot"] | None = None
_LOCAL_TTL_SECONDS = 2.0


@dataclass(frozen=True)
class ProfileSnapshot:
    """冻结的后端配置档案（不含明文凭证）。"""

    id: str
    driver: str
    endpoint: str | None
    database_name: str | None
    tenant_ref: str | None
    credential_ref: str | None
    tls_profile: str | None
    revision: int
    enabled: bool


@dataclass(frozen=True)
class RoutingSnapshot:
    """冻结的全局单行路由快照。"""

    epoch: int
    state: str
    active_migration_id: str | None
    profile: ProfileSnapshot
    updated_by: str
    updated_at: datetime


def ensure_default_routing() -> RoutingSnapshot:
    """幂等确保默认 django 档案与 id=1 路由行存在。"""
    with transaction.atomic():
        profile, _ = LogBackendProfile.objects.get_or_create(
            id=DEFAULT_DJANGO_PROFILE_ID,
            defaults={
                "driver": "django",
                "endpoint": None,
                "database_name": None,
                "tenant_ref": None,
                "credential_ref": None,
                "tls_profile": None,
                "revision": 1,
                "enabled": 1,
            },
        )
        routing, _ = LogRouting.objects.select_related("profile").get_or_create(
            id=1,
            defaults={
                "profile": profile,
                "epoch": 1,
                "state": "normal",
                "active_migration": None,
                "updated_by": "system",
                "updated_at": dj_timezone.now(),
            },
        )
    snap = _routing_to_snapshot(routing)
    _store_cache(snap)
    return snap


def get_routing_snapshot(*, force_refresh: bool = False) -> RoutingSnapshot:
    """读取当前全局路由快照（进程内短缓存 + Redis 共享快照 + 主库兜底）。"""
    global _LOCAL_CACHE
    now_mono = time.monotonic()
    if not force_refresh:
        with _LOCAL_CACHE_LOCK:
            if _LOCAL_CACHE is not None and now_mono - _LOCAL_CACHE[0] < _LOCAL_TTL_SECONDS:
                return _LOCAL_CACHE[1]
        try:
            cached = cache.get(CACHE_KEY_ROUTING_SNAPSHOT)
            if isinstance(cached, dict) and "epoch" in cached:
                snap = _dict_to_snapshot(cached)
                with _LOCAL_CACHE_LOCK:
                    _LOCAL_CACHE = (now_mono, snap)
                return snap
        except Exception:
            pass

    routing = LogRouting.objects.select_related("profile").filter(id=1).first()
    if routing is None:
        return ensure_default_routing()
    snap = _routing_to_snapshot(routing)
    _store_cache(snap)
    return snap


def invalidate_routing_cache() -> None:
    """清理本地与共享路由缓存（在配置切换提交后调用）。"""
    global _LOCAL_CACHE
    with _LOCAL_CACHE_LOCK:
        _LOCAL_CACHE = None
    try:
        cache.delete(CACHE_KEY_ROUTING_SNAPSHOT)
    except Exception:
        pass


def _store_cache(snap: RoutingSnapshot) -> None:
    global _LOCAL_CACHE
    with _LOCAL_CACHE_LOCK:
        _LOCAL_CACHE = (time.monotonic(), snap)
    try:
        cache.set(CACHE_KEY_ROUTING_SNAPSHOT, _snapshot_to_dict(snap), timeout=CACHE_TTL_ROUTING_SNAPSHOT)
    except Exception:
        pass


def profile_snapshot(p: LogBackendProfile) -> ProfileSnapshot:
    return ProfileSnapshot(
        id=str(p.id), driver=p.driver, endpoint=p.endpoint, database_name=p.database_name,
        tenant_ref=p.tenant_ref, credential_ref=p.credential_ref, tls_profile=p.tls_profile,
        revision=int(p.revision), enabled=bool(p.enabled),
    )


def _routing_to_snapshot(routing: LogRouting) -> RoutingSnapshot:
    p = routing.profile
    return RoutingSnapshot(
        epoch=int(routing.epoch),
        state=routing.state,
        active_migration_id=str(routing.active_migration_id) if routing.active_migration_id else None,
        profile=profile_snapshot(p),
        updated_by=routing.updated_by,
        updated_at=routing.updated_at.astimezone(timezone.utc),
    )


def _snapshot_to_dict(snap: RoutingSnapshot) -> dict:
    return {
        "epoch": snap.epoch,
        "state": snap.state,
        "active_migration_id": snap.active_migration_id,
        "updated_by": snap.updated_by,
        "updated_at": snap.updated_at.isoformat(),
        "profile": {
            "id": snap.profile.id,
            "driver": snap.profile.driver,
            "endpoint": snap.profile.endpoint,
            "database_name": snap.profile.database_name,
            "tenant_ref": snap.profile.tenant_ref,
            "credential_ref": snap.profile.credential_ref,
            "tls_profile": snap.profile.tls_profile,
            "revision": snap.profile.revision,
            "enabled": snap.profile.enabled,
        },
    }


def _dict_to_snapshot(data: dict) -> RoutingSnapshot:
    p = data["profile"]
    return RoutingSnapshot(
        epoch=int(data["epoch"]),
        state=str(data["state"]),
        active_migration_id=data.get("active_migration_id"),
        updated_by=str(data["updated_by"]),
        updated_at=datetime.fromisoformat(str(data["updated_at"]).replace("Z", "+00:00")).astimezone(timezone.utc),
        profile=ProfileSnapshot(
            id=str(p["id"]),
            driver=str(p["driver"]),
            endpoint=p.get("endpoint"),
            database_name=p.get("database_name"),
            tenant_ref=p.get("tenant_ref"),
            credential_ref=p.get("credential_ref"),
            tls_profile=p.get("tls_profile"),
            revision=int(p["revision"]),
            enabled=bool(p["enabled"]),
        ),
    )
