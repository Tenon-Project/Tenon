"""Guard worker handler 与调度入口。"""
from __future__ import annotations

from datetime import timedelta

from django.core.cache import cache
from django.utils import timezone

from src.apps.core.guard.contracts import RequestStatus
from src.apps.core.guard.models import GuardOutbox, GuardRequest
from src.apps.core.guard.registry import GuardRegistry, default_guard_registry
from src.apps.core.guard.services.dispatch import dispatch_due
from src.apps.workers.task_queue import TaskQueue, task_handler
from src.util.cache_keys import (
    CACHE_PREFIX_GUARD_SWEEP_CURSOR,
    CACHE_TTL_GUARD_SWEEP_CURSOR,
)
from src.util.logger import Log

_INVALIDATION_SWEEP_CURSOR_KEY = f"{CACHE_PREFIX_GUARD_SWEEP_CURSOR}invalidation"


@task_handler("guard.assess")
def handle_guard_assess(payload: dict) -> dict[str, object]:
    """worker 入口：完成异步风险评估并继续路由。"""
    request_id = str(payload.get("request_id") or "").strip()
    if not request_id:
        return {"status": "invalid", "reason": "missing_request_id"}
    from src.apps.core.guard.services.assessing import complete_assessing_request

    return complete_assessing_request(request_id)


@task_handler("guard.outbox.dispatch")
def handle_outbox_dispatch(payload: dict) -> dict[str, object]:
    """派发一批 Guard outbox 任务。"""
    if not isinstance(payload, dict):
        raise ValueError("Guard outbox 载荷必须是对象")
    unknown = set(payload) - {"limit"}
    if unknown:
        raise ValueError(f"Guard outbox 载荷包含未知字段: {', '.join(sorted(unknown))}")
    limit = int(payload.get("limit") or 20)
    return dispatch_due(limit=max(1, min(100, limit)))


@task_handler("guard.inbox.reconcile")
def handle_inbox_reconcile(payload: dict) -> dict[str, object]:
    """校对活动阶段待办索引。"""
    if not isinstance(payload, dict):
        raise ValueError("Guard inbox 载荷必须是对象")
    unknown = set(payload) - {"limit"}
    if unknown:
        raise ValueError(f"Guard inbox 载荷包含未知字段: {', '.join(sorted(unknown))}")
    from src.apps.core.guard.approval.inbox import reconcile_inbox

    limit = int(payload.get("limit") or 500)
    return reconcile_inbox(limit=max(1, min(2000, limit)))


@task_handler("guard.invalidation.sweep")
def handle_invalidation_sweep(payload: dict) -> dict[str, object]:
    """检查在途请求是否仍然有效。"""
    if not isinstance(payload, dict):
        raise ValueError("Guard invalidation 载荷必须是对象")
    unknown = set(payload) - {"limit"}
    if unknown:
        raise ValueError(f"Guard invalidation 载荷包含未知字段: {', '.join(sorted(unknown))}")
    limit = int(payload.get("limit") or 200)
    return run_invalidation_sweep(limit=max(1, min(500, limit)))


def enqueue_outbox_dispatch(limit: int = 20) -> str | None:
    """有到期任务时投递 worker 任务。"""
    now = timezone.now()
    exists = GuardOutbox.objects.filter(
        status__in=("pending", "running"),
        next_attempt_at__lte=now,
    ).exists()
    if not exists:
        return None
    return TaskQueue.enqueue(
        queue="default",
        task_type="guard.outbox.dispatch",
        payload={"limit": limit},
        idempotency_key=f"guard:outbox:{int(now.timestamp()) // 30}",
    )


def enqueue_inbox_reconcile() -> str:
    """投递待办索引校对任务。"""
    return TaskQueue.enqueue(
        queue="default",
        task_type="guard.inbox.reconcile",
        payload={"limit": 500},
        idempotency_key=f"guard:inbox:{int(timezone.now().timestamp()) // 600}",
    )


def _expire_assessing_request(request: GuardRequest, registry: GuardRegistry) -> bool:
    """把超时未完成异步评估的请求收敛为 errored。"""
    from django.db import transaction

    from src.apps.core.guard.contracts import Risk, ScopeRef
    from src.apps.core.guard.presentation import render_headline_for_kind
    from src.apps.core.guard.services.dispatch import enqueue_terminal
    from src.apps.core.guard.services.events import publish_guard_event

    with transaction.atomic():
        updated = GuardRequest.objects.filter(
            id=request.id,
            status=RequestStatus.ASSESSING.value,
        ).update(
            status=RequestStatus.ERRORED.value,
            invalidation_reason="assessing_timeout",
            updated_at=timezone.now(),
        )
        if not updated:
            return False
        enqueue_terminal(
            guard_id=str(request.id),
            kind_id=request.kind_id,
            payload_hash=request.payload_hash,
            revision=request.revision,
        )
    try:
        kind = registry.get_kind(request.kind_id)
    except Exception as exc:
        Log.warning(f"Guard 异步评估超时无法解析类型 {request.kind_id}: {exc}")
        return True
    scope = (
        ScopeRef(kind=request.scope_kind, id=request.scope_id)
        if request.scope_kind and request.scope_id
        else None
    )
    publish_guard_event(
        "guard.errored",
        guard_id=str(request.id),
        subsystem="approval",
        kind=kind,
        scope=scope,
        risk=Risk.parse(request.risk),
        status=RequestStatus.ERRORED.value,
        revision=request.revision,
        actor_user_id=request.requester_user_id,
        requester_user_id=request.requester_user_id,
        recipients=(),
        summary=request.summary,
        link=f"/guard?request={request.id}",
        headline=render_headline_for_kind(
            kind.id,
            request.payload,
            Risk.parse(request.risk),
            fallback_summary=request.summary,
            registry=registry,
        ),
    )
    Log.warning(f"Guard 异步评估超时收敛 request={request.id}")
    return True


def run_invalidation_sweep(
    limit: int = 200,
    *,
    cursor: str | None = None,
) -> dict[str, int]:
    """有界检查声明了 invalidation 的在途请求，按游标推进避免只扫第一页。"""
    page_size = max(1, int(limit))
    registry = default_guard_registry()
    if cursor is None:
        cursor = str(cache.get(_INVALIDATION_SWEEP_CURSOR_KEY) or "")
    queryset = GuardRequest.objects.filter(
        status__in=(
            RequestStatus.ASSESSING.value,
            RequestStatus.PENDING.value,
            RequestStatus.CHANGES_REQUESTED.value,
            RequestStatus.APPROVED.value,
        )
    )
    if cursor:
        queryset = queryset.filter(id__gt=cursor)
    requests = list(queryset.order_by("id")[:page_size])
    if len(requests) < page_size:
        cache.delete(_INVALIDATION_SWEEP_CURSOR_KEY)
    elif requests:
        cache.set(
            _INVALIDATION_SWEEP_CURSOR_KEY,
            str(requests[-1].id),
            CACHE_TTL_GUARD_SWEEP_CURSOR,
        )
    invalidated = 0
    assessing_cutoff = timezone.now() - timedelta(minutes=15)
    for request in requests:
        if (
            request.status == RequestStatus.ASSESSING.value
            and request.created_at < assessing_cutoff
        ):
            if _expire_assessing_request(request, registry):
                invalidated += 1
            continue
        try:
            kind = registry.get_kind(request.kind_id)
        except Exception:
            continue
        handlers = registry.handlers_for(kind)
        try:
            checker = handlers.invalidation
        except AttributeError:
            continue
        expected_status = request.status
        expected_revision = request.revision
        try:
            verdict = checker(request.payload)
        except Exception as exc:
            Log.warning(f"Guard 失效检查失败 {request.id}: {exc}")
            continue
        if verdict.valid:
            continue
        from django.db import transaction

        from src.apps.core.guard.services.dispatch import enqueue_terminal

        with transaction.atomic():
            updated = GuardRequest.objects.filter(
                id=request.id,
                status=expected_status,
                revision=expected_revision,
            ).update(
                status=RequestStatus.INVALIDATED.value,
                invalidation_reason=(verdict.reason or "invalidated")[:255],
                updated_at=timezone.now(),
            )
            if not updated:
                continue
            enqueue_terminal(
                guard_id=str(request.id),
                kind_id=request.kind_id,
                payload_hash=request.payload_hash,
                revision=expected_revision,
            )
        request.status = RequestStatus.INVALIDATED.value
        request.invalidation_reason = (verdict.reason or "invalidated")[:255]
        from src.apps.core.guard.approval.service import _publish

        _publish(
            "guard.invalidated",
            request,
            kind,
            recipients=(request.requester_user_id,) if request.requester_user_id else (),
        )
        invalidated += 1
    return {"scanned": len(requests), "invalidated": invalidated}


@task_handler("guard.confirmation.expire")
def handle_confirmation_expire(payload: dict) -> dict[str, object]:
    """过期未处理的确认挑战并收敛业务对象。"""
    if not isinstance(payload, dict):
        raise ValueError("Guard 确认过期载荷必须是对象")
    unknown = set(payload) - {"limit"}
    if unknown:
        raise ValueError(f"Guard 确认过期载荷包含未知字段: {', '.join(sorted(unknown))}")
    limit = int(payload.get("limit") or 200)
    return run_confirmation_expiry_sweep(limit=max(1, min(1000, limit)))


def run_confirmation_expiry_sweep(limit: int = 200) -> dict[str, int]:
    """把超时的确认挑战置为过期，并投递终态收敛任务。"""
    from django.db import transaction
    from django.db.models import Q

    from src.apps.core.guard.config import get_challenge_ttl_seconds, get_offline_ticket_ttl_seconds
    from src.apps.core.guard.contracts import ConfirmationStatus, Mode, Risk, ScopeRef
    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.core.guard.services.dispatch import enqueue_terminal
    from src.apps.core.guard.services.events import publish_guard_event

    now = timezone.now()
    legacy_cutoff = now - timedelta(seconds=max(get_challenge_ttl_seconds(), get_offline_ticket_ttl_seconds()))
    # 交互挑战按 challenge_expires_at 过期；异步确认单的过期时间是「保持到
    # 票据失效」的下限而非自动过期触发点，不随 TTL 置过期（保持等待人工
    # 确认），仅无过期时间的存量异步单按创建时间兜底过期。
    expired_challenge = Q(mode=Mode.INTERACTIVE.value, challenge_expires_at__lte=now) | Q(
        mode=Mode.ASYNC.value, challenge_expires_at__isnull=True, created_at__lte=legacy_cutoff,
    )
    unconfirmed = GuardConfirmation.objects.filter(
        expired_challenge,
        status__in=(ConfirmationStatus.CHALLENGED.value, ConfirmationStatus.COOLING.value),
        confirmed_at__isnull=True,
        receipt_consumed_at__isnull=True,
    )
    candidates = list(
        unconfirmed.order_by("created_at", "id")[:limit]
    )
    expired = 0
    for confirmation in candidates:
        with transaction.atomic():
            updated = unconfirmed.filter(id=confirmation.id).update(
                status=ConfirmationStatus.EXPIRED.value,
                dispatch_status=ConfirmationStatus.EXPIRED.value,
                updated_at=now,
            )
            if not updated:
                continue
            enqueue_terminal(
                guard_id=str(confirmation.id),
                kind_id=confirmation.kind_id,
                payload_hash=confirmation.payload_hash,
                revision=confirmation.revision,
            )
            confirmation.status = ConfirmationStatus.EXPIRED.value
            try:
                kind = default_guard_registry().get_kind(confirmation.kind_id)
            except Exception as exc:
                Log.warning(
                    f"Guard 确认过期事件无法解析类型 {confirmation.kind_id}: {exc}"
                )
            else:
                from src.apps.core.guard.presentation import render_headline_for_kind

                publish_guard_event(
                    "guard.expired",
                    guard_id=str(confirmation.id),
                    subsystem="confirm",
                    kind=kind,
                    scope=(
                        ScopeRef(kind=confirmation.scope_kind, id=confirmation.scope_id)
                        if confirmation.scope_kind and confirmation.scope_id
                        else None
                    ),
                    risk=Risk.parse(confirmation.risk),
                    status=ConfirmationStatus.EXPIRED.value,
                    revision=confirmation.revision,
                    actor_user_id=confirmation.actor_user_id,
                    requester_user_id=confirmation.owner_user_id,
                    recipients=(
                        (confirmation.owner_user_id,)
                        if confirmation.owner_user_id
                        else ()
                    ),
                    summary=confirmation.summary,
                    link=f"/guard?confirmation={confirmation.id}",
                    headline=render_headline_for_kind(
                        kind.id,
                        confirmation.payload,
                        Risk.parse(confirmation.risk),
                        fallback_summary=confirmation.summary,
                    ),
                )
        expired += 1
    return {"scanned": len(candidates), "expired": expired}


def run_escalation_sweep(limit: int = 200) -> dict[str, int]:
    """对超时未处理的阶段追加升级审批人。"""
    from src.apps.core.guard.approval.service import (
        _append_escalation_sources,
        _policy_for_request,
    )
    from src.apps.core.guard.contracts import ReviewerSourceRef
    from src.apps.core.guard.models import GuardStage

    registry = default_guard_registry()
    now = timezone.now()
    from django.db.models import F

    stages = list(
        GuardStage.objects.filter(
            status="active",
            request__status="pending",
            revision=F("request__revision"),
        )
        .select_related("request")
        .order_by("activated_at")[:limit]
    )
    escalated = 0
    for stage in stages:
        if stage.activated_at is None:
            continue
        try:
            policy = _policy_for_request(stage.request, registry)
        except Exception:
            continue
        hours = policy.escalate_after_hours
        if hours is None:
            continue
        if stage.activated_at + timedelta(hours=hours) > now:
            continue
        from django.db import transaction

        with transaction.atomic():
            changed = _append_escalation_sources(
                stage,
                stage.request,
                registry,
                policy.escalate_to or (ReviewerSourceRef("role", "super_admin"),),
            )
        if changed:
            escalated += 1
    return {"scanned": len(stages), "escalated": escalated}


def run_daily_digest() -> dict[str, int]:
    """发送预授权命中与自动放行摘要。"""
    from src.apps.core.contracts.notifications import NotificationRequest
    from src.apps.core.guard.models import GuardGrantHit
    from src.apps.message.services.notification_service import NotificationService

    since = timezone.now() - timedelta(days=1)
    hits = GuardGrantHit.objects.filter(created_at__gte=since).count()
    auto_passes = (
        GuardRequest.objects.filter(
            status=RequestStatus.APPROVED.value,
            break_glass_by__isnull=True,
            created_at__gte=since,
        ).count()
    )
    from django.db.models import Count

    issuer_rows = list(
        GuardGrantHit.objects.filter(
            created_at__gte=since,
            grant__issued_by__isnull=False,
        )
        .values("grant__issued_by")
        .annotate(hit_count=Count("id"))
        .order_by("-hit_count")[:5]
    )
    issuer_text = ""
    if issuer_rows:
        parts = [
            f"用户 {row['grant__issued_by']} 发放的预授权命中 {row['hit_count']} 次"
            for row in issuer_rows
        ]
        issuer_text = "；" + "；".join(parts)
    admins = set(_users_with_permission("guard.history.read_all"))
    admins.update(
        int(row["grant__issued_by"])
        for row in issuer_rows
        if row["grant__issued_by"] is not None
    )
    recipients = tuple(sorted(admins))
    if not recipients:
        return {"hits": hits, "auto_passes": auto_passes, "delivered": 0}
    NotificationService.send_notification_request(
        NotificationRequest(
            recipient_user_ids=recipients,
            category="guard",
            level="info",
            source="guard",
            title="审批每日摘要",
            content=(
                f"过去 24 小时预授权命中 {hits} 次，自动通过 {auto_passes} 次。"
                f"{issuer_text}"
            ),
        )
    )
    return {"hits": hits, "auto_passes": auto_passes, "delivered": len(recipients)}


def _users_with_permission(permission_code: str) -> tuple[int, ...]:
    """查询拥有权限码的启用用户。"""
    from src.apps.core.guard.services.identity import users_with_permission

    return tuple(sorted(users_with_permission(permission_code)))
