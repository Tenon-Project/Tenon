"""插件网关后台任务：变更通知投递、过期租约与幂等记录回收、异步域名端点探活。"""
from __future__ import annotations

from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from src.apps.plugin.models import (
    GatewayChange,
    GatewayEndpoint,
    GatewayEntryClaim,
    GatewayMutation,
    GatewayRoute,
)
from src.apps.plugin.services.gateway.changes import (
    GATEWAY_PUBLISH_TASK_TYPE,
    append_gateway_change,
    publish_pending_changes,
    schedule_change_publish_on_commit,
    serialize_endpoint_for_sync,
    serialize_route_for_sync,
)
from src.apps.plugin.services.gateway.endpoints import (
    GATEWAY_VERIFY_ENDPOINT_TASK_TYPE,
    verify_pending_endpoint,
)
from src.apps.workers.task_queue import task_handler


GATEWAY_SWEEP_EXPIRED_TASK_TYPE = "plugin.gateway.sweep_expired"
CHANGE_TOMBSTONE_RETENTION_DAYS = 7


def sweep_expired_gateway_state(*, batch_size: int = 200) -> dict[str, int]:
    """回收已过期的路由租约、端点绑定、幂等记录与超期历史变更，并补投未发布通知。"""
    now = timezone.now()
    expired_routes_count = 0
    expired_endpoints_count = 0

    with transaction.atomic():
        expired_routes = list(
            GatewayRoute.objects.select_for_update()
            .select_related("policy", "namespace", "endpoint")
            .filter(state__in=["pending", "active"], expires_at__isnull=False, expires_at__lte=now)
            .order_by("expires_at", "id")[: max(1, int(batch_size))]
        )
        for route in expired_routes:
            GatewayEntryClaim.objects.filter(route=route).delete()
            route.state = "expired"
            route.error_code = "lease_expired"
            chg = append_gateway_change(
                kind="route_revoked",
                object_id=route.id,
                object_version=int(route.version),
                payload={
                    "route_id": str(route.id),
                    "version": int(route.version),
                    "reason": "lease_expired",
                    "route": serialize_route_for_sync(route, now=now),
                },
                now=now,
            )
            route.revision = int(chg.revision)
            route.save(update_fields=["state", "error_code", "revision", "updated_at"])
            schedule_change_publish_on_commit(int(chg.revision))
            expired_routes_count += 1

        expired_eps = list(
            GatewayEndpoint.objects.select_for_update()
            .select_related("policy")
            .filter(revoked_at__isnull=True, expires_at__isnull=False, expires_at__lte=now)
            .order_by("expires_at", "id")[: max(1, int(batch_size))]
        )
        for ep in expired_eps:
            ep.revoked_at = now
            ep.save(update_fields=["revoked_at", "updated_at"])
            ep_chg = append_gateway_change(
                kind="endpoint_invalidated",
                object_id=ep.id,
                object_version=int(ep.generation),
                payload={"endpoint": serialize_endpoint_for_sync(ep)},
                now=now,
            )
            schedule_change_publish_on_commit(int(ep_chg.revision))
            expired_endpoints_count += 1

    deleted_mutations, _ = GatewayMutation.objects.filter(retain_until__lt=now).delete()

    # 保留最近修订及保留窗口内的全部墓碑，仅清理早于窗口且非最新 1000 条的已投递历史
    cutoff = now - timedelta(days=CHANGE_TOMBSTONE_RETENTION_DAYS)
    keep_floor_row = (
        GatewayChange.objects.order_by("-revision")
        .values_list("revision", flat=True)[1000:1001]
    )
    compacted_changes = 0
    if keep_floor_row:
        floor_rev = int(keep_floor_row[0])
        compacted_changes, _ = GatewayChange.objects.filter(
            published_at__isnull=False,
            created_at__lt=cutoff,
            revision__lte=floor_rev,
        ).delete()

    published = publish_pending_changes(limit=batch_size)
    return {
        "expired_routes": expired_routes_count,
        "expired_endpoints": expired_endpoints_count,
        "deleted_mutations": deleted_mutations,
        "compacted_changes": compacted_changes,
        "published_changes": published,
    }


@task_handler(GATEWAY_PUBLISH_TASK_TYPE)
def handle_publish_gateway_changes(payload: dict) -> dict[str, int]:
    """Worker 任务处理器：投递待发布的网关增量通知。"""
    _ = payload
    published = publish_pending_changes(limit=200)
    return {"published": published}


@task_handler(GATEWAY_VERIFY_ENDPOINT_TASK_TYPE)
def handle_verify_gateway_endpoint(payload: dict) -> dict[str, object]:
    """Worker 任务处理器：异步解析并校验域名授权端点 CIDR 归属。"""
    endpoint_id = str(payload.get("endpoint_id") or "").strip()
    if not endpoint_id:
        raise ValueError("endpoint_id 不能为空")
    ready = verify_pending_endpoint(endpoint_id)
    return {"endpoint_id": endpoint_id, "ready": ready}


@task_handler(GATEWAY_SWEEP_EXPIRED_TASK_TYPE)
def handle_sweep_expired_gateway_state(payload: dict) -> dict[str, int]:
    """Scheduler/Worker 任务处理器：周期补扫未投递变更并回收过期租约与幂等记录。"""
    _ = payload
    return sweep_expired_gateway_state(batch_size=200)
