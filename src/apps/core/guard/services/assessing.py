"""异步风险评估完成后的路由收敛。

自动化提交在存在异步评估器时先落 ``assessing`` 请求；worker 完成异步
评估后按最终风险重新解析策略：可预授权命中则直接进入执行，否则创建
审批阶段并发布待办事件。整个过程幂等，重复投递只处理首个 ``assessing``。
"""
from __future__ import annotations

from django.db import transaction
from django.utils import timezone

from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardKindSpec,
    GuardUnresolvable,
    RequestStatus,
    Risk,
    ScopeRef,
)
from src.apps.core.guard.models import GuardRequest
from src.apps.core.guard.presentation import render_headline_for_kind
from src.apps.core.guard.registry import GuardRegistry, default_guard_registry
from src.apps.core.guard.services import grants
from src.apps.core.guard.services.events import publish_guard_event
from src.apps.core.guard.services.policy import policy_to_dict, resolve_policy
from src.apps.core.guard.services.risk import assess_risk_async
from src.apps.core.guard.services.routing import route
from src.util.logger import Log


def _actor_from_request(request: GuardRequest) -> GuardActor:
    """从请求行恢复发起者身份。"""
    try:
        kind = ActorKind(request.requester_kind)
    except ValueError:
        kind = ActorKind.AUTOMATION
    return GuardActor(
        kind=kind,
        user_id=request.requester_user_id,
        session_ref=request.requester_session_ref,
        automation_ref=request.requester_automation_ref,
    )


def _scope_from_request(request: GuardRequest) -> ScopeRef | None:
    """恢复请求的资源范围。"""
    if not request.scope_kind or not request.scope_id:
        return None
    return ScopeRef(kind=request.scope_kind, id=request.scope_id)


def _recipients(request: GuardRequest) -> tuple[int, ...]:
    """当前阶段候选人。"""
    from src.apps.core.guard.approval.service import _stage_candidates

    return tuple(_stage_candidates(request, 0))


def _publish_requested(request: GuardRequest, kind, scope: ScopeRef | None, risk: Risk) -> None:
    """发布审批待办事件。"""
    publish_guard_event(
        "guard.requested",
        guard_id=str(request.id),
        subsystem="approval",
        kind=kind,
        scope=scope,
        risk=risk,
        status=request.status,
        revision=request.revision,
        actor_user_id=request.requester_user_id,
        requester_user_id=request.requester_user_id,
        recipients=_recipients(request),
        summary=request.summary,
        link=f"/guard?request={request.id}",
        stage_index=0,
        headline=render_headline_for_kind(
            kind.id,
            request.payload,
            risk,
            fallback_summary=request.summary,
        ),
    )


def _mark_errored(
    request: GuardRequest,
    kind: GuardKindSpec,
    scope: ScopeRef | None,
    risk: Risk,
    reason: str,
) -> dict[str, object]:
    """把无法继续路由的 assessing 请求收敛为 errored。"""
    from src.apps.core.guard.services.dispatch import enqueue_terminal

    request.status = RequestStatus.ERRORED.value
    request.invalidation_reason = reason
    request.save(update_fields=["status", "invalidation_reason", "updated_at"])
    enqueue_terminal(
        guard_id=str(request.id),
        kind_id=request.kind_id,
        payload_hash=request.payload_hash,
        revision=request.revision,
    )
    publish_guard_event(
        "guard.errored",
        guard_id=str(request.id),
        subsystem="approval",
        kind=kind,
        scope=scope,
        risk=risk,
        status=request.status,
        revision=request.revision,
        actor_user_id=request.requester_user_id,
        requester_user_id=request.requester_user_id,
        recipients=(),
        summary=request.summary,
        link=f"/guard?request={request.id}",
        headline=render_headline_for_kind(
            kind.id,
            request.payload,
            risk,
            fallback_summary=request.summary,
        ),
    )
    return {"request_id": str(request.id), "status": request.status, "reason": reason}


def complete_assessing_request(
    request_id: str,
    *,
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """完成异步评估并继续路由；返回终态摘要。"""
    registry = registry or default_guard_registry()
    with transaction.atomic():
        request = (
            GuardRequest.objects.select_for_update()
            .filter(id=request_id)
            .first()
        )
        if request is None:
            return {"request_id": request_id, "status": "missing"}
        if request.status != RequestStatus.ASSESSING.value:
            return {"request_id": request_id, "status": request.status}
        kind = registry.get_kind(request.kind_id)
        actor = _actor_from_request(request)
        scope = _scope_from_request(request)
        sync_risk = Risk.parse(request.risk)
        async_risk, _findings = assess_risk_async(kind, request.payload, actor, registry)
        final_risk = max(sync_risk, async_risk)
        policy = resolve_policy(kind, final_risk, scope)
        try:
            decision = route(
                kind=kind,
                risk=final_risk,
                scope=scope,
                actor=actor,
                policy=policy,
                registry=registry,
            )
        except GuardUnresolvable:
            return _mark_errored(
                request,
                kind,
                scope,
                final_risk,
                "assessing_unresolvable",
            )
        if decision.outcome.value != "approval":
            fallback_policy = resolve_policy(kind, sync_risk, scope)
            try:
                fallback = route(
                    kind=kind,
                    risk=sync_risk,
                    scope=scope,
                    actor=actor,
                    policy=fallback_policy,
                    registry=registry,
                )
            except GuardUnresolvable:
                fallback = None
            if fallback is None or fallback.outcome.value != "approval":
                return _mark_errored(
                    request,
                    kind,
                    scope,
                    final_risk,
                    "assessing_no_approval_route",
                )
            decision, policy = fallback, fallback_policy

        if policy.grantable:
            grant_match = grants.match_grant(
                kind,
                request.payload,
                scope,
                actor,
                final_risk,
                session_ref=actor.session_ref,
            )
            if grant_match is not None and grants.record_hit(
                grant_match.grant,
                str(request.id),
                request.payload_hash,
            ):
                from src.apps.core.guard.services.dispatch import enqueue_execute

                request.status = RequestStatus.APPROVED.value
                request.risk = int(final_risk)
                request.policy_snapshot = policy_to_dict(policy)
                request.save(
                    update_fields=["status", "risk", "policy_snapshot", "updated_at"]
                )
                enqueue_execute(
                    guard_id=str(request.id),
                    kind_id=request.kind_id,
                    payload_hash=request.payload_hash,
                    revision=request.revision,
                )
                publish_guard_event(
                    "guard.dispatched",
                    guard_id=str(request.id),
                    subsystem="approval",
                    kind=kind,
                    scope=scope,
                    risk=final_risk,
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
                        final_risk,
                        fallback_summary=request.summary,
                        registry=registry,
                    ),
                )
                return {"request_id": request_id, "status": request.status, "grant": True}

        from src.apps.core.guard.approval.service import _create_stages

        request.status = RequestStatus.PENDING.value
        request.risk = int(final_risk)
        request.policy_snapshot = policy_to_dict(policy)
        request.save(
            update_fields=["status", "risk", "policy_snapshot", "updated_at"]
        )
        _create_stages(request, decision.stages, timezone.now(), registry)

    _publish_requested(request, kind, scope, final_risk)
    Log.info(
        f"Guard 异步评估完成 request={request.id} risk={int(final_risk)} "
        f"stage={request.current_stage}"
    )
    return {"request_id": request_id, "status": request.status, "risk": int(final_risk)}


__all__ = ["complete_assessing_request"]
