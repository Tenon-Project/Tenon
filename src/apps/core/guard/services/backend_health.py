"""外部团队审批后端健康巡检与回落。

连续失败达到阈值后把后端标记为不可用：新请求回落到内置后端，在途
pending/approved 请求转 ``errored`` 并投递终态收敛。健康状态存 Redis，
丢失只会让下一次请求重新探测，属于安全侧降级。
"""
from __future__ import annotations

import json
from dataclasses import dataclass

from django.core.cache import cache
from django.utils import timezone

from src.apps.core.guard.approval.backend import BackendHandle, BackendOpen
from src.apps.core.guard.config import get_approval_backend_for_kind
from src.apps.core.guard.registry import GuardRegistry, GuardBackendRegistration
from src.util.cache_keys import (
    CACHE_PREFIX_GUARD_BACKEND_HEALTH,
    CACHE_TTL_GUARD_BACKEND_HEALTH,
)
from src.util.logger import Log

FAILURE_THRESHOLD = 3
_HEALTHY_STATUSES = frozenset({"pending", "approved", "changes_requested"})


@dataclass(frozen=True)
class BackendHealth:
    """后端健康快照。"""

    failures: int = 0
    unavailable: bool = False


def _health_key(backend_id: str) -> str:
    """返回后端健康状态缓存键。"""
    return f"{CACHE_PREFIX_GUARD_BACKEND_HEALTH}{backend_id}"


def read_health(backend_id: str) -> BackendHealth:
    """读取后端健康状态；缓存不可用时按健康处理。"""
    try:
        raw = cache.get(_health_key(backend_id))
    except Exception as exc:
        Log.warning(f"读取 Guard 后端健康状态失败 {backend_id}: {exc}")
        return BackendHealth()
    if not raw:
        return BackendHealth()
    try:
        data = json.loads(raw) if isinstance(raw, str) else raw
    except (TypeError, ValueError):
        return BackendHealth()
    if not isinstance(data, dict):
        return BackendHealth()
    return BackendHealth(
        failures=max(0, int(data.get("failures") or 0)),
        unavailable=bool(data.get("unavailable")),
    )


def _write_health(backend_id: str, health: BackendHealth) -> None:
    """写入后端健康状态。"""
    try:
        cache.set(
            _health_key(backend_id),
            json.dumps(
                {"failures": health.failures, "unavailable": health.unavailable}
            ),
            timeout=CACHE_TTL_GUARD_BACKEND_HEALTH,
        )
    except Exception as exc:
        Log.warning(f"写入 Guard 后端健康状态失败 {backend_id}: {exc}")


def record_success(backend_id: str) -> None:
    """记录一次成功对账，清零连续失败计数。"""
    _write_health(backend_id, BackendHealth())


def record_failure(backend_id: str, *, threshold: int = FAILURE_THRESHOLD) -> bool:
    """记录一次失败；返回是否刚刚越过不可用阈值。"""
    previous = read_health(backend_id)
    failures = previous.failures + 1
    unavailable = previous.unavailable or failures >= threshold
    _write_health(backend_id, BackendHealth(failures=failures, unavailable=unavailable))
    return unavailable and not previous.unavailable


def backend_available(backend_id: str) -> bool:
    """返回后端是否可用；builtin 恒可用。"""
    if backend_id == "builtin":
        return True
    return not read_health(backend_id).unavailable


def resolve_backend_for_kind(kind_id: str) -> str:
    """返回当前请求应使用的后端；不可用外部后端回落到 builtin。"""
    configured = get_approval_backend_for_kind(kind_id)
    if configured == "builtin" or backend_available(configured):
        return configured
    Log.warning(f"Guard 审批后端 {configured} 不可用，回落 builtin: kind={kind_id}")
    return "builtin"


def _backend_instance(
    registration: GuardBackendRegistration,
) -> object | None:
    """实例化后端工厂。"""
    factory = registration.factory
    if factory is None:
        return None
    return factory() if callable(factory) else factory


def open_backend(
    backend_id: str,
    *,
    request_id: str,
    kind_id: str,
    risk: int,
    summary: str,
    scope_kind: str,
    scope_id: str,
    policy_snapshot: dict[str, object],
    registry: GuardRegistry,
) -> BackendHandle | None:
    """打开外部审批单；失败时记录健康并返回 None 由调用方回落。"""
    if backend_id == "builtin":
        return None
    registration = registry.backends.get(backend_id)
    backend = _backend_instance(registration) if registration is not None else None
    if backend is None:
        record_failure(backend_id)
        Log.warning(f"Guard 审批后端未注册或工厂不可用: {backend_id}")
        return None
    try:
        handle = backend.open(
            BackendOpen(
                request_id=request_id,
                kind_id=kind_id,
                risk=int(risk),
                summary=summary,
                scope_kind=scope_kind,
                scope_id=scope_id,
                policy_snapshot=policy_snapshot,
            )
        )
    except Exception as exc:
        record_failure(backend_id)
        Log.warning(f"Guard 外部审批后端打开失败 {backend_id}: {exc}")
        return None
    if not isinstance(handle, BackendHandle):
        record_failure(backend_id)
        Log.warning(f"Guard 外部审批后端返回非法句柄 {backend_id}")
        return None
    record_success(backend_id)
    return handle


def _publish_errored(request, kind) -> None:
    """发布 errored 事件通知发起人与管理员。"""
    try:
        from src.apps.core.guard.services.events import publish_guard_event

        publish_guard_event(
            "guard.errored",
            guard_id=str(request.id),
            subsystem="approval",
            kind=kind,
            scope=None,
            risk=kind.base_risk,
            status="errored",
            revision=int(request.revision),
            actor_user_id=None,
            requester_user_id=request.requester_user_id,
            recipients=(request.requester_user_id,) if request.requester_user_id else (),
            summary=request.summary,
        )
    except Exception as exc:
        Log.warning(f"Guard errored 事件发布失败 {request.id}: {exc}")


def sweep_backend_health(
    registry: GuardRegistry | None = None,
    *,
    limit: int = 200,
) -> dict[str, int]:
    """巡检外部审批后端；不可用时收敛在途请求。"""
    from src.apps.core.guard.models import GuardRequest
    from src.apps.core.guard.registry import default_guard_registry
    from src.apps.core.guard.services.dispatch import enqueue_terminal

    active = registry or default_guard_registry()
    external = [item for item in active.backends if item != "builtin"]
    checked = 0
    unavailable = 0
    errored = 0
    for backend_id in external:
        registration = active.backends.get(backend_id)
        backend = _backend_instance(registration) if registration is not None else None
        if backend is None:
            continue
        requests = list(
            GuardRequest.objects.filter(
                backend_id=backend_id,
                status__in=tuple(_HEALTHY_STATUSES),
            ).order_by("created_at")[:limit]
        )
        checked += len(requests)
        failed = False
        for request in requests:
            try:
                backend_status = backend.status(
                    BackendHandle(
                        backend_id=backend_id,
                        request_id=str(request.id),
                        external_ref=request.external_ref,
                    )
                )
            except Exception as exc:
                failed = True
                Log.warning(f"Guard 后端对账失败 {backend_id} request={request.id}: {exc}")
                break
            decision = {
                "approved": "approve",
                "rejected": "reject",
                "changes_requested": "changes",
            }.get(str(backend_status.status))
            if decision and backend_status.actor_user_id is not None and request.status == "pending":
                try:
                    from src.apps.core.guard.approval import service as approval_service

                    approval_service.report_backend_decision(
                        backend_id=backend_id,
                        request_id=str(request.id),
                        decision=decision,
                        actor_user_id=int(backend_status.actor_user_id),
                        note=backend_status.note,
                        registry=active,
                    )
                except Exception as exc:
                    failed = True
                    Log.warning(
                        f"Guard 后端决策回传失败 {backend_id} request={request.id}: {exc}"
                    )
                    break
        if failed:
            just_unavailable = record_failure(backend_id)
            if not just_unavailable and backend_available(backend_id):
                continue
            if just_unavailable:
                unavailable += 1
            now = timezone.now()
            pending = list(
                GuardRequest.objects.filter(
                    backend_id=backend_id,
                    status__in=tuple(_HEALTHY_STATUSES),
                )
            )
            for request in pending:
                request.status = "errored"
                request.invalidation_reason = f"backend_unavailable:{backend_id}"
                request.decided_at = now
                request.save(
                    update_fields=[
                        "status",
                        "invalidation_reason",
                        "decided_at",
                        "updated_at",
                    ]
                )
                enqueue_terminal(
                    guard_id=str(request.id),
                    kind_id=request.kind_id,
                    payload_hash=request.payload_hash,
                    revision=int(request.revision),
                )
                kind = active.kinds.get(request.kind_id)
                if kind is not None:
                    _publish_errored(request, kind)
                errored += 1
        else:
            record_success(backend_id)
    return {"checked": checked, "unavailable": unavailable, "errored": errored}
