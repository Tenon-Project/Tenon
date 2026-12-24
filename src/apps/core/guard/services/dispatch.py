"""Guard outbox 与执行派发。"""
from __future__ import annotations

import uuid
from datetime import datetime, timedelta
from functools import partial

from django.db import transaction
from django.utils import timezone

from src.apps.core.guard.contracts import (
    ActorKind,
    ExecuteContext,
    GuardActor,
    RequestStatus,
    Risk,
    TerminalContext,
)
from src.apps.core.guard.models import GuardOutbox, GuardRequest, GuardVote
from src.apps.core.guard.registry import GuardRegistryError, default_guard_registry
from src.apps.core.guard.presentation import render_headline_for_kind
from src.apps.core.guard.services.events import publish_guard_event
from src.util.logger import Log

RETRY_DELAYS_SECONDS = (10, 60, 300, 1800)
MAX_ATTEMPTS = len(RETRY_DELAYS_SECONDS)


def enqueue_execute(
    *,
    guard_id: str,
    kind_id: str,
    payload_hash: str,
    revision: int,
    next_attempt_at=None,
) -> GuardOutbox:
    """幂等写入执行任务。"""
    outbox, _ = GuardOutbox.objects.get_or_create(
        guard_id=guard_id,
        action="execute",
        revision=revision,
        defaults={
            "kind_id": kind_id,
            "payload_hash": payload_hash,
            "next_attempt_at": next_attempt_at or timezone.now(),
        },
    )
    return outbox


def enqueue_terminal(
    *,
    guard_id: str,
    kind_id: str,
    payload_hash: str,
    revision: int,
) -> GuardOutbox:
    """幂等写入终态收敛任务。"""
    outbox, _ = GuardOutbox.objects.get_or_create(
        guard_id=guard_id,
        action="terminal",
        revision=revision,
        defaults={
            "kind_id": kind_id,
            "payload_hash": payload_hash,
            "next_attempt_at": timezone.now(),
        },
    )
    return outbox


def _wake_confirmation_outbox(outbox_id: str, next_attempt_at: datetime) -> None:
    """唤醒已到期的异步确认；周期扫描负责冷静期及队列故障恢复。"""
    if next_attempt_at > timezone.now():
        return
    from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable

    try:
        TaskQueue.enqueue(
            queue="default",
            task_type="guard.outbox.dispatch",
            payload={"limit": 20},
            idempotency_key=f"guard:outbox:wake:{outbox_id}",
        )
    except WorkerQueueUnavailable:
        Log.warning(f"Guard 确认 outbox {outbox_id} 唤醒失败，等待周期任务补投")


def enqueue_confirmation_execute(
    *,
    guard_id: str,
    kind_id: str,
    payload_hash: str,
    revision: int,
    next_attempt_at=None,
) -> GuardOutbox:
    """幂等写入异步操作确认的执行任务，事务提交后唤醒 worker。"""
    outbox, created = GuardOutbox.objects.get_or_create(
        guard_id=guard_id,
        action="confirm_execute",
        revision=revision,
        defaults={
            "kind_id": kind_id,
            "payload_hash": payload_hash,
            "next_attempt_at": next_attempt_at or timezone.now(),
        },
    )
    if created:
        transaction.on_commit(
            partial(_wake_confirmation_outbox, str(outbox.id), outbox.next_attempt_at),
            robust=True,
        )
    return outbox


def dispatch_due(limit: int = 20) -> dict[str, int]:
    """派发到期任务。"""
    now = timezone.now()
    stale = now - timedelta(seconds=120)
    candidates = list(
        GuardOutbox.objects.filter(
            status__in=("pending", "running"),
            next_attempt_at__lte=now,
        )
        .exclude(status="running", locked_until__gt=now)
        .order_by("next_attempt_at")
        .values_list("id", flat=True)[: max(1, limit)]
    )
    stats = {"claimed": 0, "succeeded": 0, "failed": 0}
    for outbox_id in candidates:
        claimed = _claim(outbox_id, now, stale)
        if not claimed:
            continue
        stats["claimed"] += 1
        try:
            _run(outbox_id)
        except Exception as exc:
            Log.error(f"Guard outbox 执行异常 {outbox_id}: {exc}")
            _record_failure(outbox_id, exc)
            stats["failed"] += 1
        else:
            stats["succeeded"] += 1
    return stats


def _claim(outbox_id, now, stale) -> bool:
    """原子认领任务；已持有未过期锁的任务不得被重复领取。"""
    from django.db.models import Q

    owner = str(uuid.uuid4())
    updated = GuardOutbox.objects.filter(id=outbox_id).filter(
        Q(status="pending", next_attempt_at__lte=now)
        | Q(status="running", locked_until__lte=now)
    ).update(
        status="running",
        lock_owner=owner,
        locked_until=now + timedelta(seconds=120),
        updated_at=now,
    )
    if not updated:
        return False
    GuardOutbox.objects.filter(
        id=outbox_id,
        status="running",
        lock_owner=owner,
    ).update(attempt=models_f_plus_one())
    return True


def models_f_plus_one():
    """返回 attempt 自增表达式。"""
    from django.db.models import F

    return F("attempt") + 1


def _run(outbox_id) -> None:
    """执行单条 outbox。"""
    outbox = GuardOutbox.objects.filter(id=outbox_id).first()
    if outbox is None or outbox.status != "running":
        return
    registry = default_guard_registry()
    kind = registry.get_kind(outbox.kind_id)
    handlers = registry.handlers_for(kind)

    if outbox.action == "terminal":
        request = GuardRequest.objects.filter(id=outbox.guard_id).first()
        if request is not None:
            actor = _actor_from_request(request)
            try:
                on_terminal = handlers.on_terminal
            except AttributeError:
                _mark_done(outbox)
                return
            on_terminal(
                TerminalContext(
                    guard_id=str(request.id),
                    kind_id=request.kind_id,
                    status=request.status,
                    reason=request.invalidation_reason or request.status,
                    payload=request.payload,
                    actor=actor,
                )
            )
            _mark_done(outbox)
            return
        confirmation = _confirmation_for(outbox.guard_id)
        if confirmation is None:
            _mark_done(outbox)
            return
        try:
            on_terminal = handlers.on_terminal
        except AttributeError:
            _mark_done(outbox)
            return
        on_terminal(
            TerminalContext(
                guard_id=str(confirmation.id),
                kind_id=confirmation.kind_id,
                status=confirmation.status,
                reason=confirmation.status,
                payload=confirmation.payload,
                actor=GuardActor(
                    kind=ActorKind(confirmation.actor_kind),
                    user_id=confirmation.actor_user_id,
                    session_ref=confirmation.actor_session_ref,
                    automation_ref=confirmation.automation_ref,
                ),
            )
        )
        _mark_done(outbox)
        return

    if outbox.action == "confirm_execute":
        _run_confirmation(outbox, handlers, kind)
        return

    request = GuardRequest.objects.filter(id=outbox.guard_id).first()
    if request is None:
        _mark_done(outbox)
        return
    if request.status not in {RequestStatus.APPROVED.value, RequestStatus.DISPATCHED.value}:
        _mark_done(outbox)
        return
    if request.payload_hash != outbox.payload_hash or request.revision != outbox.revision:
        _mark_done(outbox)
        return

    approved_by = tuple(
        GuardVote.objects.filter(
            stage__request_id=request.id,
            stage__revision=request.revision,
            decision="approve",
        )
        .values_list("user_id", flat=True)
        .distinct()
    )
    actor = _actor_from_request(request)
    claimed = GuardRequest.objects.filter(
        id=request.id,
        revision=outbox.revision,
        payload_hash=outbox.payload_hash,
        status__in=(RequestStatus.APPROVED.value, RequestStatus.DISPATCHED.value),
    ).update(
        status=RequestStatus.DISPATCHED.value,
        dispatch_status="dispatched",
        updated_at=timezone.now(),
    )
    if not claimed:
        _mark_done(outbox)
        return
    publish_guard_event(
        "guard.dispatched",
        guard_id=str(request.id),
        subsystem="approval",
        kind=kind,
        scope=_scope_row(request),
        risk=Risk.parse(request.risk),
        status=RequestStatus.DISPATCHED.value,
        revision=request.revision,
        actor_user_id=request.requester_user_id,
        requester_user_id=request.requester_user_id,
        recipients=(request.requester_user_id,) if request.requester_user_id else (),
        summary=request.summary,
        link=f"/guard?request={request.id}",
        headline=render_headline_for_kind(
            kind.id,
            request.payload,
            Risk.parse(request.risk),
            fallback_summary=request.summary,
        ),
    )
    result = handlers.execute(
        ExecuteContext(
            guard_id=str(request.id),
            revision=request.revision,
            kind_id=request.kind_id,
            payload=request.payload,
            payload_hash=request.payload_hash,
            actor=actor,
            approved_by=approved_by,
            idempotency_key=f"{request.id}:{request.revision}",
        )
    )
    stored_result = dict(result.detail or {"status": result.status})
    if result.ok and not result.accepted:
        terminal_status = RequestStatus.SUCCEEDED.value
        dispatch_status = "succeeded"
    elif result.accepted:
        terminal_status = RequestStatus.DISPATCHED.value
        dispatch_status = "accepted"
    else:
        terminal_status = RequestStatus.FAILED.value
        dispatch_status = "failed"
    # 执行期间 report_result/失效可能已把记录推进到更新的状态；这里只允许
    # 仍停留在本次 dispatch 认领状态的记录被写回，避免旧对象覆盖新结果。
    updated = GuardRequest.objects.filter(
        id=request.id,
        revision=outbox.revision,
        payload_hash=outbox.payload_hash,
        status=RequestStatus.DISPATCHED.value,
    ).update(
        status=terminal_status,
        dispatch_status=dispatch_status,
        result=stored_result,
        updated_at=timezone.now(),
    )
    _mark_done(outbox)
    if not updated or result.accepted:
        return
    request.status = terminal_status
    publish_guard_event(
        "guard.executed" if result.ok else "guard.failed",
        guard_id=str(request.id),
        subsystem="approval",
        kind=kind,
        scope=request.scope_kind and _scope_row(request),
        risk=request.risk,
        status=request.status,
        revision=request.revision,
        actor_user_id=request.requester_user_id,
        requester_user_id=request.requester_user_id,
        recipients=(request.requester_user_id,) if request.requester_user_id else (),
        summary=request.summary,
        link=f"/guard?request={request.id}",
        headline=render_headline_for_kind(
            kind.id,
            request.payload,
            Risk.parse(request.risk),
            fallback_summary=request.summary,
        ),
    )


def _confirmation_for(guard_id):
    """查询确认记录。"""
    from src.apps.core.guard.models import GuardConfirmation

    return GuardConfirmation.objects.filter(id=guard_id).first()


def _run_confirmation(outbox: GuardOutbox, handlers, kind) -> None:
    """执行异步操作确认。"""
    from src.apps.core.guard.models import GuardConfirmation

    confirmation = GuardConfirmation.objects.filter(id=outbox.guard_id).first()
    if confirmation is None:
        _mark_done(outbox)
        return
    if confirmation.status in {"cancelled", "expired", "failed", "invalidated"}:
        _mark_done(outbox)
        return
    if confirmation.status not in {"confirmed", "dispatched"}:
        _mark_done(outbox)
        return
    if confirmation.payload_hash != outbox.payload_hash or confirmation.revision != outbox.revision:
        _mark_done(outbox)
        return
    if confirmation.cooldown_until is not None and confirmation.cooldown_until > timezone.now():
        GuardOutbox.objects.filter(id=outbox.id).update(
            status="pending",
            next_attempt_at=confirmation.cooldown_until,
            updated_at=timezone.now(),
        )
        return
    actor = GuardActor(
        kind=ActorKind(confirmation.actor_kind),
        user_id=confirmation.actor_user_id,
        session_ref=confirmation.actor_session_ref,
        automation_ref=confirmation.automation_ref,
    )
    # 与 cancel_confirmation 竞争时以条件更新裁决：只有未被取消
    # （confirmed/dispatched）的一方能把确认推进到执行。
    claimed = GuardConfirmation.objects.filter(
        id=confirmation.id,
        status__in=("confirmed", "dispatched"),
    ).update(
        status="dispatched",
        dispatch_status="dispatched",
        updated_at=timezone.now(),
    )
    if not claimed:
        _mark_done(outbox)
        return
    confirmation.status = "dispatched"
    confirmation.dispatch_status = "dispatched"
    result = handlers.execute(
        ExecuteContext(
            guard_id=str(confirmation.id),
            revision=confirmation.revision,
            kind_id=confirmation.kind_id,
            payload=confirmation.payload,
            payload_hash=confirmation.payload_hash,
            actor=actor,
            approved_by=(confirmation.owner_user_id,) if confirmation.owner_user_id else (),
            idempotency_key=f"{confirmation.id}:{confirmation.revision}",
        )
    )
    confirmation.result = dict(result.detail or {"status": result.status})
    if result.ok and not result.accepted:
        terminal_status = "succeeded"
        dispatch_status = "succeeded"
    elif result.accepted:
        terminal_status = "dispatched"
        dispatch_status = "accepted"
    else:
        terminal_status = "failed"
        dispatch_status = "failed"
    updated = GuardConfirmation.objects.filter(
        id=confirmation.id,
        revision=outbox.revision,
        payload_hash=outbox.payload_hash,
        status="dispatched",
    ).update(
        status=terminal_status,
        dispatch_status=dispatch_status,
        result=dict(result.detail or {"status": result.status}),
        updated_at=timezone.now(),
    )
    _mark_done(outbox)
    if not updated or result.accepted:
        return
    confirmation.status = terminal_status
    publish_guard_event(
        "guard.executed" if result.ok else "guard.failed",
        guard_id=str(confirmation.id),
        subsystem="confirm",
        kind=kind,
        scope=(
            _scope_row_from_values(confirmation.scope_kind, confirmation.scope_id)
            if confirmation.scope_kind and confirmation.scope_id
            else None
        ),
        risk=confirmation.risk,
        status=confirmation.status,
        revision=confirmation.revision,
        actor_user_id=confirmation.actor_user_id,
        requester_user_id=confirmation.owner_user_id,
        recipients=(confirmation.owner_user_id,) if confirmation.owner_user_id else (),
        summary=confirmation.summary,
        link=f"/guard?confirmation={confirmation.id}",
        headline=render_headline_for_kind(
            kind.id,
            confirmation.payload,
            Risk.parse(confirmation.risk),
            fallback_summary=confirmation.summary,
        ),
    )


def _scope_row_from_values(kind: str, scope_id: str):
    """由存储列恢复单层范围。"""
    from src.apps.core.guard.contracts import ScopeRef

    return ScopeRef(kind=kind, id=scope_id)


def _actor_from_request(request: GuardRequest) -> GuardActor:
    """从审批请求恢复发起者。"""
    try:
        kind = ActorKind(request.requester_kind)
    except ValueError:
        kind = ActorKind.USER
    return GuardActor(
        kind=kind,
        user_id=request.requester_user_id,
        session_ref=request.requester_session_ref,
        automation_ref=request.requester_automation_ref,
    )


def _scope_row(request: GuardRequest):
    """恢复单层资源范围。"""
    from src.apps.core.guard.contracts import ScopeRef

    if not request.scope_kind or not request.scope_id:
        return None
    return ScopeRef(kind=request.scope_kind, id=request.scope_id)


def _mark_done(outbox: GuardOutbox) -> None:
    """标记任务完成。"""
    GuardOutbox.objects.filter(id=outbox.id).update(
        status="done",
        lock_owner="",
        locked_until=None,
        last_error="",
        updated_at=timezone.now(),
    )


def _record_failure(outbox_id, exc: Exception) -> None:
    """记录失败并按退避重试。"""
    outbox = GuardOutbox.objects.filter(id=outbox_id).first()
    if outbox is None:
        return
    attempt = max(1, outbox.attempt)
    if attempt >= MAX_ATTEMPTS:
        GuardOutbox.objects.filter(id=outbox_id).update(
            status="dead",
            last_error=str(exc)[:2000],
            lock_owner="",
            locked_until=None,
            updated_at=timezone.now(),
        )
        _fail_request(outbox)
        return
    delay = RETRY_DELAYS_SECONDS[min(attempt - 1, len(RETRY_DELAYS_SECONDS) - 1)]
    GuardOutbox.objects.filter(id=outbox_id).update(
        status="pending",
        next_attempt_at=timezone.now() + timedelta(seconds=delay),
        last_error=str(exc)[:2000],
        lock_owner="",
        locked_until=None,
        updated_at=timezone.now(),
    )


def _fail_request(outbox: GuardOutbox) -> None:
    """重试耗尽后把请求或确认置为失败、收敛业务并发布事件。"""
    registry = default_guard_registry()
    if outbox.action == "confirm_execute":
        from src.apps.core.guard.models import GuardConfirmation

        confirmation = GuardConfirmation.objects.filter(id=outbox.guard_id).first()
        if confirmation is not None:
            confirmation.status = "failed"
            confirmation.dispatch_status = "failed"
            confirmation.result = {"error": outbox.last_error}
            confirmation.save(
                update_fields=["status", "dispatch_status", "result", "updated_at"]
            )
            _call_on_terminal(
                registry,
                guard_id=str(confirmation.id),
                kind_id=confirmation.kind_id,
                status="failed",
                reason="retry_exhausted",
                payload=confirmation.payload,
                actor_user_id=confirmation.actor_user_id,
                automation_ref=confirmation.automation_ref,
            )
        return
    request = GuardRequest.objects.filter(id=outbox.guard_id).first()
    if request is None:
        return
    request.status = RequestStatus.FAILED.value
    request.dispatch_status = "failed"
    request.result = {"error": outbox.last_error}
    request.save(update_fields=["status", "dispatch_status", "result", "updated_at"])
    kind = registry.get_kind(request.kind_id)
    _call_on_terminal(
        registry,
        guard_id=str(request.id),
        kind_id=request.kind_id,
        status=request.status,
        reason="retry_exhausted",
        payload=request.payload,
        actor_user_id=request.requester_user_id,
        automation_ref="",
    )
    publish_guard_event(
        "guard.failed",
        guard_id=str(request.id),
        subsystem="approval",
        kind=kind,
        scope=_scope_row(request),
        risk=request.risk,
        status=request.status,
        revision=request.revision,
        actor_user_id=request.requester_user_id,
        requester_user_id=request.requester_user_id,
        recipients=(request.requester_user_id,) if request.requester_user_id else (),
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


def _call_on_terminal(
    registry,
    *,
    guard_id: str,
    kind_id: str,
    status: str,
    reason: str,
    payload,
    actor_user_id: int | None,
    automation_ref: str,
) -> None:
    """调用 kind 的终态收敛函数；业务异常不得中断失败记录。"""
    from src.apps.core.guard.contracts import ActorKind, GuardActor, TerminalContext

    try:
        handlers = registry.handlers_for(registry.get_kind(kind_id))
        on_terminal = handlers.on_terminal
    except (GuardRegistryError, AttributeError):
        return
    try:
        on_terminal(TerminalContext(
            guard_id=guard_id,
            kind_id=kind_id,
            status=status,
            reason=reason,
            payload=payload,
            actor=GuardActor(
                kind=ActorKind.USER if actor_user_id is not None else ActorKind.AUTOMATION,
                user_id=actor_user_id,
                automation_ref=automation_ref,
            ),
        ))
    except Exception as exc:
        Log.warning(f"Guard 终态收敛失败 {guard_id}: {exc}")
