"""插件网关配置与授权变更流：快照生成、增量查询、副本水位确认与通知唤醒。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
import time
import uuid

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.plugin.models import (
    GatewayChange,
    GatewayEndpoint,
    GatewayGrantEpoch,
    GatewayPolicy,
    GatewayRevision,
    GatewayRoute,
)
from src.apps.plugin.services.gateway.repository import (
    list_ready_gateway_watermarks,
    next_committed_revision,
)
from src.util.cache_keys import (
    CACHE_CHANNEL_GW_SVC_NOTIFY,
    CACHE_PREFIX_GW_SVC_ACK,
    CACHE_PREFIX_GW_SVC_BOOT,
    CACHE_TTL_GW_SVC_ACK,
    CACHE_TTL_GW_SVC_BOOT,
)
from src.util.logger import Log


GATEWAY_PUBLISH_TASK_TYPE = "plugin.gateway.publish_changes"
_SNAPSHOT_CACHE_PREFIX = "sm:gw:svc:snap:"
_SNAPSHOT_CACHE_TTL = 30


class ChangeCursorExpiredError(Exception):
    """网关副本增量游标已落后于保留历史，要求重新拉取全量快照（HTTP 410）。"""


class SnapshotExpiredError(Exception):
    """分页快照会话不存在或已过期，要求从首页重新拉取（HTTP 410）。"""


class StaleBootIdError(Exception):
    """网关副本提交了已退役启动实例的 boot_id 或回退水位（HTTP 409）。"""


def effective_route_state(route: GatewayRoute, *, now: datetime | None = None) -> str:
    """按当前时间计算路由的有效生命周期状态（清理 Worker 延迟不延长租约）。"""
    current_now = now or timezone.now()
    if route.state in {"pending", "active"} and route.expires_at is not None and route.expires_at <= current_now:
        return "expired"
    return str(route.state)


def serialize_policy_for_sync(policy: GatewayPolicy) -> dict[str, object]:
    """序列化单条策略供 Go 网关同步（不含任何证书私钥或敏感凭据）。"""
    return {
        "id": str(policy.id),
        "owner_plugin_id": policy.owner_plugin_id,
        "service": policy.service,
        "version": int(policy.version),
        "entry_rules": list(policy.entry_rules or []),
        "target_rules": list(policy.target_rules or []),
        "allow_public": bool(policy.allow_public),
        "outage_mode": policy.outage_mode,
        "grace_seconds": int(policy.grace_seconds) if policy.grace_seconds is not None else None,
        "enabled": bool(policy.enabled),
    }


def serialize_endpoint_for_sync(endpoint: GatewayEndpoint) -> dict[str, object]:
    """序列化单条端点绑定供 Go 网关同步。"""
    return {
        "id": str(endpoint.id),
        "policy_id": str(endpoint.policy_id),
        "owner_plugin_id": endpoint.policy.owner_plugin_id,
        "service": endpoint.policy.service,
        "resource_id": endpoint.resource_id,
        "binding_name": endpoint.binding_name,
        "transport": endpoint.transport,
        "proof_kind": endpoint.proof_kind,
        "node_uuid": str(endpoint.node_uuid) if endpoint.node_uuid else None,
        "instance_id": endpoint.instance_id,
        "generation": int(endpoint.generation),
        "binding_ref": str(endpoint.binding_ref),
        "scheme": endpoint.scheme,
        "target_host": endpoint.target_host,
        "target_port": int(endpoint.target_port),
        "readiness_state": endpoint.readiness_state,
        "expires_at": endpoint.expires_at.isoformat() if endpoint.expires_at else None,
        "revoked_at": endpoint.revoked_at.isoformat() if endpoint.revoked_at else None,
    }


def serialize_route_for_sync(route: GatewayRoute, *, now: datetime | None = None) -> dict[str, object]:
    """序列化单条路由供 Go 网关同步。"""
    state = effective_route_state(route, now=now)
    return {
        "id": str(route.id),
        "policy_id": str(route.policy_id),
        "policy_version": int(route.policy.version),
        "owner_plugin_id": route.policy.owner_plugin_id,
        "service": route.policy.service,
        "namespace_id": str(route.namespace_id),
        "host_ascii": route.namespace.host_ascii,
        "endpoint_id": str(route.endpoint_id),
        "endpoint_generation": int(route.endpoint.generation),
        "resource_id": route.resource_id,
        "path_prefix": route.path_prefix,
        "access": route.access,
        "protocols": list(route.protocols or []),
        "version": int(route.version),
        "lease_id": str(route.lease_id) if route.lease_id else None,
        "expires_at": route.expires_at.isoformat() if route.expires_at else None,
        "state": state,
        "revision": int(route.revision),
        "outage_mode": route.policy.outage_mode,
        "grace_seconds": int(route.policy.grace_seconds) if route.policy.grace_seconds is not None else None,
    }


def serialize_grant_epoch_for_sync(grant_epoch: GatewayGrantEpoch) -> dict[str, object]:
    """序列化主体/资源授权代次供 Go 网关同步。"""
    return {
        "policy_id": str(grant_epoch.policy_id),
        "owner_plugin_id": grant_epoch.policy.owner_plugin_id,
        "service": grant_epoch.policy.service,
        "resource_id": grant_epoch.resource_id,
        "subject_key": grant_epoch.subject_key,
        "epoch": int(grant_epoch.epoch),
    }


def append_gateway_change(
    *,
    kind: str,
    object_id: uuid.UUID,
    object_version: int,
    payload: Mapping[str, object],
    now: datetime | None = None,
) -> GatewayChange:
    """在当前写事务末尾递增全局修订号并追加一条变更记录。"""
    current_now = now or timezone.now()
    revision = next_committed_revision()
    return GatewayChange.objects.create(
        revision=revision,
        kind=kind,
        object_id=object_id,
        object_version=int(object_version),
        payload=dict(payload),
        published_at=None,
        attempts=0,
        next_retry_at=current_now,
    )


def schedule_change_publish_on_commit(revision: int) -> None:
    """注册 ``transaction.on_commit`` 回调唤醒后台 Worker 投递变更通知。"""

    def _wake() -> None:
        from src.apps.workers.runtime import resolve_worker_mode
        from src.apps.workers.task_queue import TaskQueue

        try:
            TaskQueue.enqueue(
                "default",
                GATEWAY_PUBLISH_TASK_TYPE,
                {"min_revision": int(revision)},
                idempotency_key=f"plugin-gw-pub:{int(revision)}",
            )
        except Exception as exc:
            Log.warning(f"[PluginGateway] 变更投递任务入队失败 rev={revision}: {exc}")
        if resolve_worker_mode() == "disabled":
            try:
                publish_pending_changes(limit=100)
            except Exception as exc:
                Log.debug(f"[PluginGateway] 内联通知唤醒跳过 rev={revision}: {exc}")

    transaction.on_commit(_wake)


def _publish_redis_wakeup(max_revision: int) -> None:
    """向 Redis Pub/Sub 频道广播轻量修订号唤醒通知（仅触发拉取，不承载真相）。"""
    import json

    try:
        from src.util.redis_client import get_redis_client

        conn = get_redis_client(write=True)
        conn.publish(
            CACHE_CHANNEL_GW_SVC_NOTIFY,
            json.dumps({"revision": int(max_revision), "ts_ms": int(time.time() * 1000)}),
        )
    except Exception:
        cache.set(f"{CACHE_CHANNEL_GW_SVC_NOTIFY}:latest", int(max_revision), timeout=60)


def publish_pending_changes(*, limit: int = 200) -> int:
    """扫描未投递的 ``GatewayChange`` 记录，标记已投递并发送唤醒信号。"""
    now = timezone.now()
    batch = list(
        GatewayChange.objects.filter(
            published_at__isnull=True,
            next_retry_at__lte=now,
        )
        .order_by("revision")[: max(1, int(limit))]
    )
    if not batch:
        return 0
    ids = [item.id for item in batch]
    max_rev = max(int(item.revision) for item in batch)
    GatewayChange.objects.filter(id__in=ids, published_at__isnull=True).update(
        published_at=now,
        attempts=1,
        updated_at=now,
    )
    _publish_redis_wakeup(max_rev)
    return len(batch)


def register_gateway_boot_session(gateway_id: str, boot_id: str) -> None:
    """在拉取全量快照时登记网关副本的新启动实例，并将旧 boot_id 归入已退役集合。"""
    clean_gw = gateway_id.strip()
    clean_boot = boot_id.strip()
    if not clean_gw or not clean_boot:
        return
    boot_key = f"{CACHE_PREFIX_GW_SVC_BOOT}{clean_gw}"
    existing = cache.get(boot_key)
    retired: list[str] = []
    if isinstance(existing, Mapping):
        prev_retired = existing.get("retired_boots", [])
        if isinstance(prev_retired, list):
            retired = [str(item) for item in prev_retired if type(item) is str and item != clean_boot][-16:]
        prev_boot = existing.get("boot_id")
        if type(prev_boot) is str and prev_boot and prev_boot != clean_boot:
            if prev_boot in retired:
                raise StaleBootIdError(f"boot_id 已退役: {clean_boot}")
            retired.append(prev_boot)
    cache.set(
        boot_key,
        {
            "boot_id": clean_boot,
            "retired_boots": retired,
            "registered_at_ms": int(time.time() * 1000),
        },
        timeout=max(CACHE_TTL_GW_SVC_BOOT, 300),
    )
    index_key = f"{CACHE_PREFIX_GW_SVC_BOOT}index"
    known = cache.get(index_key)
    gw_set = {str(item) for item in known if type(item) is str} if isinstance(known, (list, tuple, set)) else set()
    gw_set.add(clean_gw)
    cache.set(index_key, sorted(gw_set), timeout=max(CACHE_TTL_GW_SVC_BOOT, 300))


def build_gateway_snapshot(
    *,
    gateway_id: str = "",
    boot_id: str = "",
    snapshot_id: str | None = None,
    page: int = 1,
    page_size: int = 500,
) -> dict[str, object]:
    """在同一一致性数据库视图下构建全量同步快照，支持绑定 ``snapshot_id`` 分页读取。"""
    if page < 1 or not 1 <= page_size <= 2000:
        raise ValueError("分页参数超出允许范围")

    if snapshot_id:
        cached = cache.get(f"{_SNAPSHOT_CACHE_PREFIX}{snapshot_id}")
        if not isinstance(cached, Mapping):
            raise SnapshotExpiredError("快照分页会话已失效，请重新拉取")
        full_data = dict(cached)
    else:
        if gateway_id and boot_id:
            register_gateway_boot_session(gateway_id, boot_id)
        with transaction.atomic():
            now = timezone.now()
            rev_row = GatewayRevision.objects.filter(id=1).first()
            revision = int(rev_row.current) if rev_row is not None else 0
            policies = [
                serialize_policy_for_sync(p)
                for p in GatewayPolicy.objects.all().order_by("id")
            ]
            endpoints = [
                serialize_endpoint_for_sync(ep)
                for ep in GatewayEndpoint.objects.select_related("policy").all().order_by("id")
            ]
            routes: list[dict[str, object]] = []
            revoked_generations: list[dict[str, object]] = []
            for rt in GatewayRoute.objects.select_related("policy", "namespace", "endpoint").all().order_by("id"):
                eff_state = effective_route_state(rt, now=now)
                if eff_state in {"pending", "active"}:
                    routes.append(serialize_route_for_sync(rt, now=now))
                else:
                    revoked_generations.append(
                        {
                            "route_id": str(rt.id),
                            "version": int(rt.version),
                            "state": eff_state,
                            "revision": int(rt.revision),
                        }
                    )
            grant_epochs = [
                serialize_grant_epoch_for_sync(ge)
                for ge in GatewayGrantEpoch.objects.select_related("policy").all().order_by("id")
            ]
        generated_id = str(uuid.uuid4())
        full_data = {
            "snapshot_id": generated_id,
            "revision": revision,
            "policies": policies,
            "endpoints": endpoints,
            "routes": routes,
            "grant_epochs": grant_epochs,
            "revoked_generations": revoked_generations,
        }
        cache.set(f"{_SNAPSHOT_CACHE_PREFIX}{generated_id}", full_data, timeout=_SNAPSHOT_CACHE_TTL)

    all_routes = list(full_data["routes"]) if isinstance(full_data.get("routes"), list) else []
    total_routes = len(all_routes)
    total_pages = max(1, (total_routes + page_size - 1) // page_size)
    if page > total_pages:
        raise SnapshotExpiredError("请求的快照页码超出总页数")
    start = (page - 1) * page_size
    end = start + page_size
    return {
        "snapshot_id": full_data["snapshot_id"],
        "revision": full_data["revision"],
        "page": page,
        "page_size": page_size,
        "total_pages": total_pages,
        "has_more": page < total_pages,
        "policies": full_data["policies"] if page == 1 else [],
        "endpoints": full_data["endpoints"] if page == 1 else [],
        "routes": all_routes[start:end],
        "grant_epochs": full_data["grant_epochs"] if page == 1 else [],
        "revoked_generations": full_data["revoked_generations"] if page == 1 else [],
    }


def list_changes_after(*, after_revision: int, limit: int = 500) -> dict[str, object]:
    """按修订号严格递增返回增量变更批次；游标早于保留历史或存在缺口时抛出 410。"""
    if type(after_revision) is not int or isinstance(after_revision, bool) or after_revision < 0:
        raise ValueError("after 必须是非负整数")
    bounded_limit = min(500, max(1, int(limit)))

    with transaction.atomic():
        rev_row = GatewayRevision.objects.filter(id=1).first()
        head_revision = int(rev_row.current) if rev_row is not None else 0
        if after_revision > head_revision:
            raise ChangeCursorExpiredError("游标高于当前主库修订水位")

        oldest = GatewayChange.objects.order_by("revision").values_list("revision", flat=True).first()
        if head_revision > 0:
            if oldest is None:
                if after_revision < head_revision:
                    raise ChangeCursorExpiredError("变更历史已回收，需要重新拉取快照")
            else:
                oldest_rev = int(oldest)
                if after_revision < oldest_rev - 1:
                    raise ChangeCursorExpiredError("游标早于最早保留修订，需要重新拉取快照")

        rows = list(
            GatewayChange.objects.filter(revision__gt=after_revision)
            .order_by("revision")[: bounded_limit + 1]
        )

    has_more = len(rows) > bounded_limit
    batch = rows[:bounded_limit]
    expected_prev = after_revision
    items: list[dict[str, object]] = []
    for row in batch:
        current_rev = int(row.revision)
        if expected_prev > 0 and current_rev != expected_prev + 1:
            raise ChangeCursorExpiredError(
                f"检测到修订缺口 {expected_prev} -> {current_rev}，需要重新拉取快照"
            )
        expected_prev = current_rev
        items.append(
            {
                "revision": current_rev,
                "kind": row.kind,
                "object_id": str(row.object_id),
                "object_version": int(row.object_version),
                "payload": dict(row.payload or {}),
            }
        )

    next_after = int(batch[-1].revision) if batch else after_revision
    return {
        "changes": items,
        "next_after": next_after,
        "head_revision": head_revision,
        "has_more": has_more,
    }


def record_gateway_ack(
    *,
    gateway_id: str,
    boot_id: str,
    applied_revision: int,
    errors: Sequence[str] = (),
) -> dict[str, object]:
    """记录网关副本水位确认，拒绝已退役 boot_id 与版本回退，并推进达标待发布路由为 active。"""
    clean_gw = gateway_id.strip()
    clean_boot = boot_id.strip()
    if not clean_gw or not clean_boot:
        raise ValueError("gateway_id 与 boot_id 不能为空")
    if type(applied_revision) is not int or isinstance(applied_revision, bool) or applied_revision < 0:
        raise ValueError("applied_revision 必须是非负整数")

    rev_row = GatewayRevision.objects.filter(id=1).first()
    head_revision = int(rev_row.current) if rev_row is not None else 0
    if applied_revision > head_revision:
        raise StaleBootIdError("applied_revision 超出控制面当前修订水位")

    boot_key = f"{CACHE_PREFIX_GW_SVC_BOOT}{clean_gw}"
    boot_record = cache.get(boot_key)
    retired: list[str] = []
    if isinstance(boot_record, Mapping):
        prev_retired = boot_record.get("retired_boots", [])
        if isinstance(prev_retired, list):
            retired = [str(item) for item in prev_retired if type(item) is str]
        if clean_boot in retired:
            raise StaleBootIdError(f"过期启动实例 boot_id 被拒绝: {clean_boot}")
        active_boot = boot_record.get("boot_id")
        if type(active_boot) is str and active_boot and active_boot != clean_boot:
            retired = (retired + [active_boot])[-16:]

    ack_key = f"{CACHE_PREFIX_GW_SVC_ACK}{clean_gw}:{clean_boot}"
    prev_ack = cache.get(ack_key)
    if isinstance(prev_ack, Mapping):
        prev_rev = prev_ack.get("applied_revision")
        if type(prev_rev) is int and applied_revision < prev_rev:
            raise StaleBootIdError(
                f"同一 boot_id 水位禁止回退: {applied_revision} < {prev_rev}"
            )

    now_ms = int(time.time() * 1000)
    sanitized_errors = [str(e)[:256] for e in errors if type(e) is str and e.strip()][:16]
    cache.set(
        boot_key,
        {
            "boot_id": clean_boot,
            "retired_boots": retired,
            "registered_at_ms": now_ms,
        },
        timeout=max(CACHE_TTL_GW_SVC_BOOT, 300),
    )
    index_key = f"{CACHE_PREFIX_GW_SVC_BOOT}index"
    known = cache.get(index_key)
    gw_set = {str(item) for item in known if type(item) is str} if isinstance(known, (list, tuple, set)) else set()
    gw_set.add(clean_gw)
    cache.set(index_key, sorted(gw_set), timeout=max(CACHE_TTL_GW_SVC_BOOT, 300))

    cache.set(
        ack_key,
        {
            "gateway_id": clean_gw,
            "boot_id": clean_boot,
            "applied_revision": applied_revision,
            "updated_at_ms": now_ms,
            "errors": sanitized_errors,
        },
        timeout=CACHE_TTL_GW_SVC_ACK,
    )

    promoted = 0
    if not sanitized_errors:
        promoted = _promote_acked_pending_routes()
    return {
        "gateway_id": clean_gw,
        "boot_id": clean_boot,
        "applied_revision": applied_revision,
        "head_revision": head_revision,
        "promoted_routes": promoted,
    }


def _promote_acked_pending_routes() -> int:
    """检查待发布路由：当所有仍在服务的目标网关副本均已确认到达该修订时推进为 active。"""
    watermarks = list_ready_gateway_watermarks()
    if not watermarks:
        return 0
    watermark_by_gw = {
        wm.gateway_id: wm
        for wm in watermarks
        if not wm.errors
    }
    if not watermark_by_gw:
        return 0

    now = timezone.now()
    candidates = list(
        GatewayRoute.objects.filter(state="pending").only(
            "id", "revision", "required_gateways", "expires_at", "state"
        )
    )
    to_activate: list[uuid.UUID] = []
    to_expire: list[uuid.UUID] = []
    for route in candidates:
        if route.expires_at is not None and route.expires_at <= now:
            to_expire.append(route.id)
            continue
        req_gws = [
            str(g)
            for g in (route.required_gateways or [])
            if type(g) is str and g.strip()
        ]
        live_targets = [g for g in req_gws if g in watermark_by_gw]
        if req_gws and not live_targets:
            live_targets = list(watermark_by_gw.keys())
        elif not req_gws:
            live_targets = list(watermark_by_gw.keys())

        if live_targets and all(
            watermark_by_gw[g].applied_revision >= int(route.revision)
            for g in live_targets
        ):
            to_activate.append(route.id)

    promoted = 0
    if to_activate:
        promoted = GatewayRoute.objects.filter(id__in=to_activate, state="pending").update(
            state="active",
            updated_at=now,
        )
    if to_expire:
        GatewayRoute.objects.filter(id__in=to_expire, state="pending").update(
            state="expired",
            updated_at=now,
        )
    return int(promoted)
