"""团队审批服务：创建、投票、修订、转交、加签、紧急审批。"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from uuid import uuid4

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.core.guard.approval.inbox import clear_stage_index, rebuild_stage_index
from src.apps.core.guard.canonical import normalized_payload
from src.apps.core.guard.approval.resolver import (
    assignment_user_ids,
    can_transfer_target,
    can_view_request,
    eligibility_basis,
    is_eligible,
    resolve_stage,
    scope_from_request,
)
from src.apps.core.guard.config import get_nudge_interval_minutes
from src.apps.core.guard.services.backend_health import (
    open_backend,
    resolve_backend_for_kind,
)
from src.apps.core.guard.contracts import (
    GuardActor,
    GuardDenied,
    GuardKindSpec,
    GuardUnresolvable,
    PreviewBundle,
    RequestStatus,
    ReviewerSourceRef,
    Risk,
    RiskPolicy,
    ScopeRef,
)
from src.apps.core.guard.models import (
    GuardAssignment,
    GuardComment,
    GuardInboxIndex,
    GuardRequest,
    GuardRequestRevision,
    GuardStage,
    GuardVote,
)
from src.apps.core.guard.services.policy import policy_to_dict
from src.apps.core.guard.registry import GuardRegistry, GuardRegistryError, default_guard_registry
from src.apps.core.guard.services.dispatch import enqueue_execute, enqueue_terminal
from src.apps.core.guard.services.events import publish_guard_event
from src.util.cache_keys import CACHE_PREFIX_GUARD_NUDGE
from src.util.logger import Log

TERMINAL_STATUSES = frozenset(
    {
        RequestStatus.REJECTED.value,
        RequestStatus.WITHDRAWN.value,
        RequestStatus.INVALIDATED.value,
        RequestStatus.CANCELLED.value,
        RequestStatus.ERRORED.value,
        RequestStatus.SUCCEEDED.value,
        RequestStatus.FAILED.value,
    }
)


def create_request(
    *,
    kind: GuardKindSpec,
    intent,
    actor: GuardActor,
    scope: ScopeRef | None,
    risk: Risk,
    decision,
    policy: RiskPolicy,
    payload_hash: str,
    summary: str,
    idempotency_key: str,
    now=None,
    registry: GuardRegistry | None = None,
    defer_assessing: bool = False,
) -> GuardRequest:
    """创建团队审批请求与阶段。

    ``defer_assessing=True`` 时只落 ``assessing`` 请求与修订快照；阶段由
    异步评估完成后的 worker 继续创建，期间不发布 ``guard.requested``。
    """
    moment = now or timezone.now()
    existing = GuardRequest.objects.filter(
        kind_id=kind.id,
        idempotency_key=idempotency_key,
    )
    if actor.user_id is None:
        existing = existing.filter(requester_automation_ref=actor.automation_ref)
    else:
        existing = existing.filter(requester_user_id=actor.user_id)
    existing = existing.first()
    if existing is not None:
        if existing.payload_hash != payload_hash:
            raise GuardDenied("幂等键已用于不同的操作内容")
        return existing
    if defer_assessing:
        return _create_assessing_request(
            kind=kind,
            intent=intent,
            actor=actor,
            scope=scope,
            risk=risk,
            policy=policy,
            payload_hash=payload_hash,
            summary=summary,
            idempotency_key=idempotency_key,
            moment=moment,
        )
    backend_id = resolve_backend_for_kind(kind.id)
    if not decision.stages:
        raise GuardUnresolvable("审批策略没有可解析的阶段")
    request_id = uuid4()
    external_ref = ""
    if backend_id != "builtin":
        from src.apps.core.guard.registry import default_guard_registry

        handle = open_backend(
            backend_id,
            request_id=str(request_id),
            kind_id=kind.id,
            risk=int(risk),
            summary=summary,
            scope_kind=scope.kind if scope else "",
            scope_id=scope.id if scope else "",
            policy_snapshot=policy_to_dict(policy),
            registry=registry or default_guard_registry(),
        )
        if handle is None:
            backend_id = "builtin"
        else:
            external_ref = handle.external_ref
    with transaction.atomic():
        request = GuardRequest.objects.create(
            id=request_id,
            kind_id=kind.id,
            requester_kind=actor.kind.value,
            requester_user_id=actor.user_id,
            requester_session_ref=actor.session_ref,
            requester_automation_ref=actor.automation_ref,
            scope_kind=scope.kind if scope else "",
            scope_id=scope.id if scope else "",
            risk=int(risk),
            payload=normalized_payload(intent.payload),
            payload_hash=payload_hash,
            policy_snapshot=policy_to_dict(policy),
            backend_id=backend_id,
            external_ref=external_ref,
            status=RequestStatus.PENDING.value,
            summary=summary[:255],
            idempotency_key=idempotency_key,
        )
        GuardRequestRevision.objects.create(
            request=request,
            revision=1,
            payload=normalized_payload(intent.payload),
            payload_hash=payload_hash,
            submitted_at=moment,
            note=intent.reason,
        )
        _create_stages(request, decision.stages, moment, registry)
        _audit(
            "guard.request.create",
            actor.user_id,
            {
                "request_id": str(request.id),
                "kind_id": kind.id,
                "risk": int(risk),
            },
        )
    _publish(
        "guard.requested",
        request,
        kind,
        recipients=_stage_candidates(request, 0),
        stage_index=0,
    )
    return request


def _create_assessing_request(
    *,
    kind: GuardKindSpec,
    intent,
    actor: GuardActor,
    scope: ScopeRef | None,
    risk: Risk,
    policy: RiskPolicy,
    payload_hash: str,
    summary: str,
    idempotency_key: str,
    moment,
) -> GuardRequest:
    """创建 ``assessing`` 请求（异步评估完成前不建阶段、不发待办）。"""
    request_id = uuid4()
    with transaction.atomic():
        request = GuardRequest.objects.create(
            id=request_id,
            kind_id=kind.id,
            requester_kind=actor.kind.value,
            requester_user_id=actor.user_id,
            requester_session_ref=actor.session_ref,
            requester_automation_ref=actor.automation_ref,
            scope_kind=scope.kind if scope else "",
            scope_id=scope.id if scope else "",
            risk=int(risk),
            payload=normalized_payload(intent.payload),
            payload_hash=payload_hash,
            policy_snapshot=policy_to_dict(policy),
            backend_id="builtin",
            external_ref="",
            status=RequestStatus.ASSESSING.value,
            summary=summary[:255],
            idempotency_key=idempotency_key,
        )
        GuardRequestRevision.objects.create(
            request=request,
            revision=1,
            payload=normalized_payload(intent.payload),
            payload_hash=payload_hash,
            submitted_at=moment,
            note=intent.reason,
        )
        _audit(
            "guard.request.assessing",
            actor.user_id,
            {
                "request_id": str(request.id),
                "kind_id": kind.id,
                "risk": int(risk),
            },
        )
    return request


def _create_stages(request: GuardRequest, stages, moment, registry: GuardRegistry | None = None) -> None:
    """创建阶段并把第一个阶段置为活动。"""
    created: list[GuardStage] = []
    for resolved in stages:
        stage = GuardStage.objects.create(
            request=request,
            revision=request.revision,
            index=resolved.index,
            quorum=resolved.quorum,
            required=resolved.required,
            sources=[source.to_dict() for source in resolved.sources],
            status="active" if resolved.index == 0 else "waiting",
            activated_at=moment if resolved.index == 0 else None,
        )
        created.append(stage)
    if created:
        request.current_stage = 0
        request.save(update_fields=["current_stage", "updated_at"])
        rebuild_stage_index(created[0])
        _ensure_stage_staffed(
            created[0],
            request,
            registry or default_guard_registry(),
        )


def _ensure_stage_staffed(
    stage: GuardStage,
    request: GuardRequest,
    registry: GuardRegistry,
) -> None:
    """候选人不足时追加升级来源并发布降级事件。"""
    candidates = GuardInboxIndex.objects.filter(stage=stage).count()
    if candidates >= stage.required:
        return
    policy = _policy_for_request(request, registry)
    _append_escalation_sources(
        stage,
        request,
        registry,
        policy.escalate_to or (ReviewerSourceRef("role", "super_admin"),),
    )


def _append_escalation_sources(
    stage: GuardStage,
    request: GuardRequest,
    registry: GuardRegistry,
    extra_sources: tuple[ReviewerSourceRef, ...],
) -> bool:
    """追加升级来源并重建索引，返回是否有变化。"""
    sources = list(stage.sources) if isinstance(stage.sources, list) else []
    existing = {
        f"{str(item.get('kind') or '')}:{str(item.get('value') or '')}"
        for item in sources
        if isinstance(item, Mapping)
    }
    appended = False
    for source in extra_sources:
        key = f"{source.kind}:{source.value}"
        if key in existing:
            continue
        sources.append(source.to_dict())
        existing.add(key)
        appended = True
    if not appended:
        return False
    stage.sources = sources
    stage.save(update_fields=["sources"])
    rebuild_stage_index(stage, registry)
    kind = registry.get_kind(request.kind_id)
    _publish(
        "guard.degraded",
        request,
        kind,
        recipients=(),
        stage_index=stage.index,
    )
    return True


def _stage_candidates(request: GuardRequest, index: int) -> tuple[int, ...]:
    """返回阶段候选人。"""
    stage = request.stages.filter(revision=request.revision, index=index).first()
    if stage is None:
        return ()
    return tuple(
        GuardInboxIndex.objects.filter(stage=stage)
        .values_list("user_id", flat=True)
        .distinct()
    )


def activate_next_stage(
    request: GuardRequest,
    next_index: int,
    registry: GuardRegistry | None = None,
) -> GuardStage | None:
    """激活下一阶段。"""
    stage = request.stages.filter(revision=request.revision, index=next_index).first()
    if stage is None:
        return None
    stage.status = "active"
    stage.activated_at = timezone.now()
    stage.save(update_fields=["status", "activated_at"])
    request.current_stage = next_index
    request.save(update_fields=["current_stage", "updated_at"])
    rebuild_stage_index(stage)
    _ensure_stage_staffed(stage, request, registry or default_guard_registry())
    return stage


def report_backend_decision(
    *,
    backend_id: str,
    decision: str,
    actor_user_id: int,
    external_ref: str = "",
    request_id: str = "",
    note: str = "",
    plugin_id: str = "",
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """接收外部审批后端回传的决策并转成 Guard 投票。

    状态迁移与执行仍由 Guard 完成；外部后端只能决定审批结论。插件回传时
    必须证明自己是该后端的注册 owner。
    """
    active_registry = registry or default_guard_registry()
    backend_key = str(backend_id or "").strip()
    if not backend_key or backend_key == "builtin":
        raise GuardDenied("无效的外部审批后端")
    registration = active_registry.backends.get(backend_key)
    if registration is None:
        raise GuardDenied("外部审批后端未注册")
    if plugin_id and registration.owner != plugin_id:
        raise GuardDenied("插件无权代表其他审批后端回传决策")
    from src.apps.user_manager.models import User

    actor = User.objects.filter(id=int(actor_user_id), disable=False).first()
    if actor is None:
        raise GuardDenied("审批人不存在或已停用")
    request = None
    if request_id:
        request = GuardRequest.objects.filter(id=request_id).first()
    elif external_ref:
        request = GuardRequest.objects.filter(
            backend_id=backend_key,
            external_ref=external_ref,
        ).first()
    if request is None or request.backend_id != backend_key:
        raise GuardDenied("外部审批单不存在或后端不匹配")
    return vote(
        str(request.id),
        user_id=actor.id,
        decision=decision,
        note=note,
        registry=active_registry,
        external_backend=backend_key,
    )


def vote(
    request_id: str,
    *,
    user_id: int,
    decision: str,
    note: str = "",
    step_up_method: str = "",
    grant_lifetime: str = "",
    grant_max_risk: Risk | None = None,
    registry: GuardRegistry | None = None,
    external_backend: str = "",
) -> dict[str, object]:
    """投票；``external_backend`` 非空时代表外部审批后端回传的决策。"""
    if decision not in {"approve", "reject", "changes"}:
        raise ValueError("投票决策必须是 approve/reject/changes")
    active_registry = registry or default_guard_registry()
    with transaction.atomic():
        request = (
            GuardRequest.objects.select_for_update()
            .filter(id=request_id)
            .first()
        )
        if request is None:
            raise GuardDenied("审批请求不存在")
        if external_backend and request.requester_user_id == user_id:
            raise GuardDenied("外部审批后端不得由发起人决策")
        if request.status in TERMINAL_STATUSES:
            return _vote_result(request)
        if request.status != RequestStatus.PENDING.value:
            raise GuardDenied(f"当前状态不允许投票: {request.status}")
        stage = request.stages.filter(
            revision=request.revision,
            status="active",
        ).first()
        if stage is None:
            raise GuardDenied("当前没有活动阶段")
        if not external_backend and not is_eligible(user_id, stage, request, active_registry):
            raise GuardDenied("当前用户不在本阶段审批人范围内")
        if not external_backend and _vote_requires_step_up(request) and not step_up_method:
            raise GuardDenied("该风险等级投票需要完成二次验证")
        try:
            GuardVote.objects.create(
                stage=stage,
                user_id=user_id,
                decision=decision,
                note=note[:2000],
                step_up_method=step_up_method,
                basis=(
                    {"kind": "external_backend", "value": external_backend}
                    if external_backend
                    else eligibility_basis(user_id, stage, request, active_registry)
                ),
            )
        except IntegrityError:
            return _vote_result(request)
        _resolve_stage_notifications(request, stage, user_id)
        if decision == "approve" and grant_lifetime and request.requester_user_id is not None:
            _issue_vote_grant(
                request,
                user_id,
                grant_lifetime,
                min(grant_max_risk or Risk.parse(request.risk), Risk.parse(request.risk)),
            )

        if decision == "reject":
            stage.status = "rejected"
            stage.save(update_fields=["status"])
            request.status = RequestStatus.REJECTED.value
            request.decided_at = timezone.now()
            request.save(update_fields=["status", "decided_at", "updated_at"])
            _audit(
                "guard.request.reject",
                user_id,
                {"request_id": str(request.id)},
            )
            _finish_terminal(request, "rejected", active_registry)
            return _vote_result(request)
        if decision == "changes":
            kind = active_registry.get_kind(request.kind_id)
            if not kind.revisable:
                raise GuardDenied("该操作类型不支持驳回修订")
            request.status = RequestStatus.CHANGES_REQUESTED.value
            request.save(update_fields=["status", "updated_at"])
            clear_stage_index(stage)
            _publish(
                "guard.changes_requested",
                request,
                kind,
                recipients=_requester_recipients(request),
            )
            return _vote_result(request)

        approved = stage.votes.filter(decision="approve").count()
        required = _required_for_stage(stage, request, active_registry)
        cosign_users = set(
            stage.assignments.filter(kind="cosign", active=True).values_list(
                "user_id", flat=True
            )
        )
        approved_users = set(
            stage.votes.filter(decision="approve").values_list("user_id", flat=True)
        )
        missing_cosign = cosign_users - approved_users
        if missing_cosign or approved < required:
            _publish(
                "guard.decided",
                request,
                active_registry.get_kind(request.kind_id),
                recipients=_requester_recipients(request),
                stage_index=stage.index,
            )
            return _vote_result(request)

        stage.status = "passed"
        stage.passed_at = timezone.now()
        stage.save(update_fields=["status", "passed_at"])
        clear_stage_index(stage)
        next_stage = request.stages.filter(
            revision=request.revision,
            index=stage.index + 1,
        ).first()
        kind = active_registry.get_kind(request.kind_id)
        if next_stage is not None:
            activate_next_stage(request, next_stage.index, active_registry)
            _publish(
                "guard.stage_activated",
                request,
                kind,
                recipients=_stage_candidates(request, next_stage.index),
                stage_index=next_stage.index,
            )
            return _vote_result(request)

        request.status = RequestStatus.APPROVED.value
        request.decided_at = timezone.now()
        request.save(update_fields=["status", "decided_at", "updated_at"])
        _audit(
            "guard.request.approve",
            user_id,
            {"request_id": str(request.id), "approved": approved},
        )
        enqueue_execute(
            guard_id=str(request.id),
            kind_id=request.kind_id,
            payload_hash=request.payload_hash,
            revision=request.revision,
        )
        _publish(
            "guard.decided",
            request,
            kind,
            recipients=_requester_recipients(request),
            stage_index=stage.index,
        )
        return _vote_result(request)


def _required_for_stage(stage: GuardStage, request: GuardRequest, registry: GuardRegistry) -> int:
    """计算阶段法定票数。"""
    if stage.quorum == "all":
        candidates = set(resolve_stage(stage, request, registry))
        candidates.update(assignment_user_ids(stage))
        return max(1, len(candidates))
    return max(1, stage.required)


def _vote_requires_step_up(request: GuardRequest) -> bool:
    """策略快照要求二次验证，或风险达到 CRITICAL 时，投票必须二次验证。"""
    if Risk.parse(request.risk) >= Risk.CRITICAL:
        return True
    return bool(request.policy_snapshot.get("step_up_required"))


def _issue_vote_grant(request: GuardRequest, user_id: int, lifetime: str, max_risk: Risk) -> None:
    """审批人投票时给发起人发放预授权（Q8：只能给发起人）。"""
    from src.apps.core.guard.config import get_preset
    from src.apps.core.guard.services.grants import grant_fingerprint, issue_grant
    from src.apps.core.guard.services.grants import GrantError

    if get_preset() == "strict" and lifetime == "forever":
        raise GuardDenied("严格预设下不能发放永久预授权")
    kind = default_guard_registry().get_kind(request.kind_id)
    scope = scope_from_request(request)
    try:
        grant = issue_grant(
            kind_id=request.kind_id,
            scope=scope,
            grantee_user_id=request.requester_user_id,
            lifetime=lifetime,
            max_risk=max_risk,
            issued_by=user_id,
            issued_via="decision",
            source_guard_id=str(request.id),
            match_fingerprint=grant_fingerprint(kind, request.payload),
        )
    except GrantError as exc:
        raise GuardDenied(str(exc)) from exc
    _audit(
        "guard.grant.issue",
        user_id,
        {
            "grant_id": str(grant.id),
            "kind_id": grant.kind_id,
            "grantee_user_id": grant.grantee_user_id,
        },
    )


def _vote_result(request: GuardRequest) -> dict[str, object]:
    """返回当前投票状态。"""
    stage = request.stages.filter(revision=request.revision, status="active").first()
    approved = stage.votes.filter(decision="approve").count() if stage is not None else 0
    return {
        "request_id": str(request.id),
        "status": request.status,
        "current_stage": request.current_stage,
        "approved": approved,
        "required": stage.required if stage is not None else 0,
    }


def _finish_terminal(
    request: GuardRequest,
    reason: str,
    registry: GuardRegistry | None = None,
) -> None:
    """写入终态收敛任务并发布事件。"""
    enqueue_terminal(
        guard_id=str(request.id),
        kind_id=request.kind_id,
        payload_hash=request.payload_hash,
        revision=request.revision,
    )
    active_registry = registry or default_guard_registry()
    kind = active_registry.get_kind(request.kind_id)
    _publish(
        "guard.decided",
        request,
        kind,
        recipients=_requester_recipients(request),
        reason=reason,
    )


def withdraw(
    request_id: str,
    *,
    user_id: int,
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """发起人撤回。"""
    with transaction.atomic():
        request = GuardRequest.objects.select_for_update().filter(id=request_id).first()
        if request is None:
            raise GuardDenied("审批请求不存在")
        if request.requester_user_id != user_id:
            raise GuardDenied("只有发起人可以撤回")
        if request.status not in {
            RequestStatus.PENDING.value,
            RequestStatus.CHANGES_REQUESTED.value,
        }:
            raise GuardDenied("当前状态不允许撤回")
        request.status = RequestStatus.WITHDRAWN.value
        request.decided_at = timezone.now()
        request.save(update_fields=["status", "decided_at", "updated_at"])
        active_stage = request.stages.filter(
            revision=request.revision,
            status="active",
        ).first()
        if active_stage is not None:
            _resolve_stage_notifications(request, active_stage, user_id)
        _clear_request_indexes(request)
        _finish_terminal(request, "withdrawn", registry)
    return {"request_id": str(request.id), "status": request.status}


def revise(
    request_id: str,
    *,
    user_id: int,
    payload: Mapping[str, object],
    note: str = "",
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """驳回后提交修订。"""
    from src.apps.core.guard.canonical import payload_hash as compute_hash

    active_registry = registry or default_guard_registry()
    with transaction.atomic():
        request = GuardRequest.objects.select_for_update().filter(id=request_id).first()
        if request is None:
            raise GuardDenied("审批请求不存在")
        if request.requester_user_id != user_id:
            raise GuardDenied("只有发起人可以修订")
        if request.status != RequestStatus.CHANGES_REQUESTED.value:
            raise GuardDenied("当前状态不允许修订")
        kind = active_registry.get_kind(request.kind_id)
        if not kind.revisable:
            raise GuardDenied("该操作类型不支持修订")
        handlers = active_registry.handlers_for(kind)
        try:
            handlers.revise(request.payload, payload)
        except Exception as exc:
            raise GuardDenied(f"修订校验失败: {exc}") from exc
        new_hash = compute_hash(payload)
        request.revision += 1
        request.payload = dict(payload)
        request.payload_hash = new_hash
        request.status = RequestStatus.PENDING.value
        request.current_stage = 0
        request.save(
            update_fields=[
                "revision",
                "payload",
                "payload_hash",
                "status",
                "current_stage",
                "updated_at",
            ]
        )
        GuardRequestRevision.objects.create(
            request=request,
            revision=request.revision,
            payload=dict(payload),
            payload_hash=new_hash,
            submitted_at=timezone.now(),
            note=note[:2000],
        )
        _clear_request_indexes(request)
        _create_stages_from_snapshot(request, kind, active_registry)
    _publish(
        "guard.requested",
        request,
        kind,
        recipients=_stage_candidates(request, 0),
        stage_index=0,
    )
    return {"request_id": str(request.id), "status": request.status, "revision": request.revision}


def _create_stages_from_snapshot(
    request: GuardRequest,
    kind: GuardKindSpec,
    registry: GuardRegistry,
) -> None:
    """按策略快照重建新修订版的阶段。"""
    stages = request.policy_snapshot.get("stages")
    if not isinstance(stages, list):
        raise GuardUnresolvable("策略快照缺少阶段定义")
    moment = timezone.now()
    for index, item in enumerate(stages):
        if not isinstance(item, Mapping):
            continue
        sources = item.get("sources") if isinstance(item.get("sources"), list) else []
        stage = GuardStage.objects.create(
            request=request,
            revision=request.revision,
            index=index,
            quorum=str(item.get("quorum") or "n"),
            required=max(1, int(item.get("required") or 1)),
            sources=sources,
            status="active" if index == 0 else "waiting",
            activated_at=moment if index == 0 else None,
        )
        if index == 0:
            rebuild_stage_index(stage, registry)
            _ensure_stage_staffed(stage, request, registry)


def transfer(
    request_id: str,
    *,
    user_id: int,
    to_user_id: int,
    note: str = "",
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """转交当前阶段审批权。"""
    active_registry = registry or default_guard_registry()
    with transaction.atomic():
        request = GuardRequest.objects.select_for_update().filter(id=request_id).first()
        if request is None:
            raise GuardDenied("审批请求不存在")
        if request.status != RequestStatus.PENDING.value:
            raise GuardDenied("当前状态不允许转交")
        stage = request.stages.filter(revision=request.revision, status="active").first()
        if stage is None:
            raise GuardDenied("当前没有活动阶段")
        if not is_eligible(user_id, stage, request, active_registry):
            raise GuardDenied("当前用户不在本阶段审批人范围内")
        policy = _policy_for_request(request, active_registry)
        if not can_transfer_target(
            to_user_id,
            request,
            active_registry,
            risk=Risk.parse(request.risk),
            transfer_mode=policy.transfer,
        ):
            raise GuardDenied("转交目标不满足范围可见或审批资格要求")
        hop = (
            stage.assignments.filter(kind="transfer_in").order_by("-hop").values_list("hop", flat=True).first()
            or 0
        ) + 1
        if hop > 3:
            raise GuardDenied("转交链最多 3 跳")
        GuardAssignment.objects.create(
            stage=stage,
            user_id=user_id,
            kind="transfer_out",
            via_user_id=to_user_id,
            hop=hop,
            active=False,
        )
        GuardAssignment.objects.create(
            stage=stage,
            user_id=to_user_id,
            kind="transfer_in",
            via_user_id=user_id,
            hop=hop,
            active=True,
        )
        rebuild_stage_index(stage, active_registry)
        _ensure_stage_staffed(stage, request, active_registry)
        _resolve_stage_notifications(request, stage, user_id)
    kind = active_registry.get_kind(request.kind_id)
    _publish(
        "guard.transferred",
        request,
        kind,
        recipients=(to_user_id, request.requester_user_id) if request.requester_user_id else (to_user_id,),
        stage_index=stage.index,
    )
    return {"request_id": str(request.id), "to_user_id": to_user_id, "hop": hop}


def cosign(
    request_id: str,
    *,
    user_id: int,
    target_user_id: int,
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """加签：当前阶段追加一个必须通过的人。"""
    active_registry = registry or default_guard_registry()
    with transaction.atomic():
        request = GuardRequest.objects.select_for_update().filter(id=request_id).first()
        if request is None:
            raise GuardDenied("审批请求不存在")
        if request.status != RequestStatus.PENDING.value:
            raise GuardDenied("当前状态不允许加签")
        stage = request.stages.filter(revision=request.revision, status="active").first()
        if stage is None:
            raise GuardDenied("当前没有活动阶段")
        if not is_eligible(user_id, stage, request, active_registry):
            raise GuardDenied("当前用户不在本阶段审批人范围内")
        if target_user_id == request.requester_user_id:
            raise GuardDenied("不能给发起人加签")
        from src.apps.core.guard.services.identity import user_is_enabled

        if not user_is_enabled(target_user_id):
            raise GuardDenied("加签目标用户不可用")
        GuardAssignment.objects.create(
            stage=stage,
            user_id=target_user_id,
            kind="cosign",
            via_user_id=user_id,
            hop=0,
            active=True,
        )
        stage.required += 1
        stage.save(update_fields=["required"])
        rebuild_stage_index(stage, active_registry)
    kind = active_registry.get_kind(request.kind_id)
    _publish(
        "guard.cosigned",
        request,
        kind,
        recipients=(target_user_id, request.requester_user_id) if request.requester_user_id else (target_user_id,),
        stage_index=stage.index,
    )
    return {"request_id": str(request.id), "cosign_user_id": target_user_id}


def break_glass(
    request_id: str,
    *,
    user_id: int,
    reason: str,
    step_up_method: str,
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """紧急审批。"""
    if not reason.strip():
        raise GuardDenied("紧急审批必须填写原因")
    if not step_up_method:
        raise GuardDenied("紧急审批需要完成二次验证")
    if not _is_super_admin(user_id):
        raise GuardDenied("只有超级管理员可以发起紧急审批")
    active_registry = registry or default_guard_registry()
    with transaction.atomic():
        request = GuardRequest.objects.select_for_update().filter(id=request_id).first()
        if request is None:
            raise GuardDenied("审批请求不存在")
        if request.status != RequestStatus.PENDING.value:
            raise GuardDenied("当前状态不允许紧急审批")
        policy = _policy_for_request(request, active_registry)
        if not policy.break_glass:
            raise GuardDenied("当前策略禁止紧急审批")
        request.status = RequestStatus.APPROVED.value
        request.break_glass_by = user_id
        request.decided_at = timezone.now()
        request.invalidation_reason = reason[:255]
        request.save(
            update_fields=[
                "status",
                "break_glass_by",
                "decided_at",
                "invalidation_reason",
                "updated_at",
            ]
        )
        for stage in request.stages.filter(revision=request.revision, status__in=("waiting", "active")):
            _resolve_stage_notifications(request, stage, user_id)
            stage.status = "skipped"
            stage.save(update_fields=["status"])
        _clear_request_indexes(request)
        enqueue_execute(
            guard_id=str(request.id),
            kind_id=request.kind_id,
            payload_hash=request.payload_hash,
            revision=request.revision,
        )
    kind = active_registry.get_kind(request.kind_id)
    _publish(
        "guard.break_glass",
        request,
        kind,
        recipients=_super_admin_ids(),
    )
    return {"request_id": str(request.id), "status": request.status}


def comment(request_id: str, *, user_id: int, body: str, registry: GuardRegistry | None = None) -> dict[str, object]:
    """发表评论。"""
    if not body.strip():
        raise GuardDenied("评论不能为空")
    active_registry = registry or default_guard_registry()
    with transaction.atomic():
        request = GuardRequest.objects.select_for_update().filter(id=request_id).first()
        if request is None:
            raise GuardDenied("审批请求不存在")
        allowed = request.requester_user_id == user_id
        if not allowed:
            stage = request.stages.filter(revision=request.revision, status="active").first()
            allowed = stage is not None and is_eligible(user_id, stage, request, active_registry)
        if not allowed:
            raise GuardDenied("只有发起人或当前候选人可以评论")
        item = GuardComment.objects.create(
            request=request,
            author_id=user_id,
            body=body[:4000],
        )
    kind = active_registry.get_kind(request.kind_id)
    _publish(
        "guard.commented",
        request,
        kind,
        recipients=_stage_candidates(request, request.current_stage),
        stage_index=request.current_stage,
    )
    return {"comment_id": str(item.id), "request_id": str(request.id)}


def nudge(request_id: str, *, user_id: int) -> dict[str, object]:
    """催办。"""
    from django.core.cache import cache

    request = GuardRequest.objects.filter(id=request_id).first()
    if request is None:
        raise GuardDenied("审批请求不存在")
    if request.requester_user_id != user_id:
        raise GuardDenied("只有发起人可以催办")
    ttl = get_nudge_interval_minutes() * 60
    key = f"{CACHE_PREFIX_GUARD_NUDGE}{request.id}"
    if not cache.add(key, "1", timeout=ttl):
        raise GuardDenied("催办过于频繁，请稍后再试")
    kind = default_guard_registry().get_kind(request.kind_id)
    _publish(
        "guard.nudged",
        request,
        kind,
        recipients=_stage_candidates(request, request.current_stage),
        stage_index=request.current_stage,
    )
    return {"request_id": str(request.id), "nudged": True}


def batch_vote(
    *,
    request_ids: tuple[str, ...],
    user_id: int,
    decision: str,
    note: str = "",
    step_up_method: str = "",
) -> list[dict[str, object]]:
    """批量投票；调用方需保证同一类型且同一风险等级。"""
    if len(request_ids) > 50:
        raise GuardDenied("单批最多 50 条")
    requests = list(GuardRequest.objects.filter(id__in=request_ids))
    if len(requests) != len(set(request_ids)):
        raise GuardDenied("存在不存在的审批请求")
    kinds = {item.kind_id for item in requests}
    risks = {item.risk for item in requests}
    if len(kinds) > 1 or len(risks) > 1:
        raise GuardDenied("批量投票只允许同一类型且同一风险等级")
    results: list[dict[str, object]] = []
    for request_id in request_ids:
        try:
            results.append(
                vote(
                    request_id,
                    user_id=user_id,
                    decision=decision,
                    note=note,
                    step_up_method=step_up_method,
                )
            )
        except GuardDenied as exc:
            results.append(
                {"request_id": request_id, "status": "error", "message": str(exc)}
            )
    return results


def get_request_detail(
    request_id: str,
    *,
    user_id: int,
    allow_all: bool = False,
    registry: GuardRegistry | None = None,
) -> dict[str, object]:
    """返回审批详情，并做 IDOR 检查。"""
    active_registry = registry or default_guard_registry()
    request = GuardRequest.objects.filter(id=request_id).first()
    if request is None:
        raise GuardDenied("审批请求不存在")
    if not can_view_request(user_id, request, active_registry, allow_all=allow_all):
        raise GuardDenied("无权查看该审批请求")
    return serialize_request(request, detail=True, registry=active_registry)


def _kind_labels(kind_id: str) -> dict[str, str]:
    """返回受控操作类型的本地化标签；未声明时为空。"""
    try:
        kind = default_guard_registry().get_kind(kind_id)
    except GuardRegistryError:
        return {}
    return dict(kind.labels)


def _plugin_card_ui_for_kind_id(
    kind_id: str,
    registry: GuardRegistry | None = None,
) -> dict[str, str] | None:
    """安全读取受控操作类型的插件卡片元数据；未注册时返回 None。"""
    from src.apps.core.guard.presentation import plugin_card_ui_for_kind

    try:
        active_registry = registry or default_guard_registry()
        kind = active_registry.get_kind(kind_id)
    except GuardRegistryError:
        return None
    return plugin_card_ui_for_kind(kind)


def _build_request_preview(
    request: GuardRequest,
    registry: GuardRegistry | None = None,
) -> dict[str, object] | None:
    """安全构建审批详情的结构化预览；无处理器或异常时降级为 None。"""
    from src.apps.core.guard.presentation import preview_to_dict
    from src.apps.core.guard.preview_schema import sanitize_preview_bundle

    try:
        active_registry = registry or default_guard_registry()
        kind = active_registry.get_kind(request.kind_id)
        handlers = active_registry.handlers_for(kind)
        risk = Risk.parse(request.risk)
        payload = request.payload if isinstance(request.payload, Mapping) else {}
        bundle = handlers.preview(payload, risk)
        if not isinstance(bundle, PreviewBundle):
            return None
        sanitized = sanitize_preview_bundle(bundle)
        if sanitized is None:
            return None
        return preview_to_dict(sanitized)
    except Exception as exc:
        Log.warning(f"Guard 审批详情构建预览失败 {request.id} ({request.kind_id}): {exc}")
        return None


def _resolve_user_names(user_ids: Iterable[int | None]) -> dict[int, str]:
    """批量解析用户展示名（优先 realName，回退 userName）。"""
    ids = sorted({int(uid) for uid in user_ids if uid is not None})
    if not ids:
        return {}
    from src.apps.user_manager.models import User

    result: dict[int, str] = {}
    for row in User.objects.filter(id__in=ids).values("id", "realName", "userName"):
        display = str(row.get("realName") or "").strip() or str(row.get("userName") or "").strip()
        if display:
            result[int(row["id"])] = display
    return result


def serialize_request(
    request: GuardRequest,
    *,
    detail: bool = False,
    registry: GuardRegistry | None = None,
    user_names: Mapping[int, str] | None = None,
) -> dict[str, object]:
    """序列化审批请求。"""
    stage_rows = list(
        request.stages.filter(revision=request.revision)
        .prefetch_related("votes", "assignments", "inbox_entries")
        .order_by("index")
    )
    comment_rows = list(request.comments.order_by("created_at")) if detail else []
    if user_names is None:
        ids_to_resolve: list[int | None] = [request.requester_user_id]
        for stage in stage_rows:
            for item in stage.votes.all():
                ids_to_resolve.append(item.user_id)
        for item in comment_rows:
            ids_to_resolve.append(item.author_id)
        user_names = _resolve_user_names(ids_to_resolve)

    stages = []
    for stage in stage_rows:
        votes = [
            {
                "user_id": item.user_id,
                "user_name": user_names.get(item.user_id, ""),
                "decision": item.decision,
                "note": item.note,
                "created_at": item.created_at.isoformat(),
            }
            for item in sorted(stage.votes.all(), key=lambda v: v.created_at)
        ]
        assignments = [
            {
                "user_id": item.user_id,
                "kind": item.kind,
                "via_user_id": item.via_user_id,
                "hop": item.hop,
                "active": item.active,
            }
            for item in sorted(stage.assignments.all(), key=lambda a: a.created_at)
        ]
        stages.append(
            {
                "index": stage.index,
                "status": stage.status,
                "quorum": stage.quorum,
                "required": stage.required,
                "sources": stage.sources,
                "votes": votes,
                "assignments": assignments,
                "candidates": sorted(
                    {entry.user_id for entry in stage.inbox_entries.all()}
                ),
            }
        )
    data: dict[str, object] = {
        "id": str(request.id),
        "kind_id": request.kind_id,
        "kind_labels": _kind_labels(request.kind_id),
        "requester_user_id": request.requester_user_id,
        "requester_name": user_names.get(request.requester_user_id, "") if request.requester_user_id is not None else "",
        "scope_kind": request.scope_kind,
        "scope_id": request.scope_id,
        "risk": request.risk,
        "revision": request.revision,
        "payload_hash": request.payload_hash,
        "status": request.status,
        "current_stage": request.current_stage,
        "summary": request.summary,
        "created_at": request.created_at.isoformat(),
        "updated_at": request.updated_at.isoformat(),
        "decided_at": request.decided_at.isoformat() if request.decided_at else None,
        "stages": stages,
    }
    if detail:
        data["payload"] = request.payload
        data["policy_snapshot"] = request.policy_snapshot
        data["result"] = request.result
        data["break_glass_by"] = request.break_glass_by
        data["comments"] = [
            {
                "id": str(item.id),
                "author_id": item.author_id,
                "author_name": user_names.get(item.author_id, ""),
                "body": item.body,
                "created_at": item.created_at.isoformat(),
            }
            for item in comment_rows
        ]
        data["revisions"] = [
            {
                "revision": item.revision,
                "payload_hash": item.payload_hash,
                "submitted_at": item.submitted_at.isoformat(),
                "note": item.note,
            }
            for item in request.revisions.order_by("revision")
        ]
        data["preview"] = _build_request_preview(request, registry=registry)
        data["plugin_card_ui"] = _plugin_card_ui_for_kind_id(
            request.kind_id,
            registry=registry,
        )
    return data


def list_requests(
    *,
    box: str,
    user_id: int,
    allow_all: bool = False,
    page: int = 1,
    page_size: int = 20,
) -> dict[str, object]:
    """按待办箱列出审批请求。"""
    queryset = GuardRequest.objects.all()
    if box == "inbox":
        request_ids = GuardInboxIndex.objects.filter(user_id=user_id).values_list("request_id", flat=True)
        queryset = queryset.filter(id__in=request_ids)
    elif box == "mine":
        queryset = queryset.filter(requester_user_id=user_id)
    elif box == "done":
        voted = GuardVote.objects.filter(user_id=user_id).values("stage__request_id")
        queryset = queryset.filter(id__in=voted)
    elif box == "review":
        queryset = queryset.filter(status__in=("pending", "changes_requested", "approved"))
    elif box == "history":
        if not allow_all:
            voted = GuardVote.objects.filter(user_id=user_id).values("stage__request_id")
            queryset = queryset.filter(requester_user_id=user_id) | queryset.filter(id__in=voted)
    else:
        raise GuardDenied("未知的待办箱")
    total = queryset.distinct().count()
    offset = max(0, (page - 1) * page_size)
    items = list(
        queryset.order_by("-created_at")
        .distinct()
        .prefetch_related("stages__votes", "stages__assignments", "stages__inbox_entries")[offset : offset + page_size]
    )
    ids_to_resolve: list[int | None] = []
    for item in items:
        ids_to_resolve.append(item.requester_user_id)
        for stage in item.stages.all():
            if stage.revision == item.revision:
                for vote in stage.votes.all():
                    ids_to_resolve.append(vote.user_id)
    user_names = _resolve_user_names(ids_to_resolve)
    return {
        "items": [serialize_request(item, user_names=user_names) for item in items],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def apply_preset(preset: str, *, user_id: int) -> dict[str, object]:
    """切换预设并写审计。"""
    from src.apps.core.guard.config import VALID_PRESETS

    if preset not in VALID_PRESETS:
        raise GuardDenied("未知预设")
    from src.apps.setting.models import Settings

    Settings.objects.update_or_create(
        key="guard.preset",
        defaults={"value": preset, "lastModifiedUser_id": user_id},
    )
    _audit("guard.preset.change", user_id, {"preset": preset})
    return {"preset": preset}


def save_policy_override(
    *,
    kind_id: str,
    risk: Risk,
    scope: ScopeRef | None,
    policy: RiskPolicy,
    user_id: int,
) -> dict[str, object]:
    """保存按类型/风险/范围的策略覆盖。"""
    from src.apps.core.guard.models import GuardPolicyOverride

    instance, created = GuardPolicyOverride.objects.update_or_create(
        kind_id=kind_id,
        risk=int(risk),
        scope_kind=scope.kind if scope else "",
        scope_id=scope.id if scope else "",
        defaults={
            "policy": policy_to_dict(policy),
            "updated_by": user_id,
        },
    )
    version = instance.version + (0 if created else 1)
    instance.version = version
    instance.save(update_fields=["version"])
    return {
        "id": str(instance.id),
        "kind_id": kind_id,
        "risk": int(risk),
        "version": version,
    }


def list_policy_overrides() -> list[dict[str, object]]:
    """列出全部策略覆盖。"""
    from src.apps.core.guard.models import GuardPolicyOverride

    return [
        {
            "id": str(item.id),
            "kind_id": item.kind_id,
            "risk": item.risk,
            "scope_kind": item.scope_kind,
            "scope_id": item.scope_id,
            "policy": item.policy,
            "version": item.version,
        }
        for item in GuardPolicyOverride.objects.order_by("kind_id", "risk")
    ]


def _policy_for_request(request: GuardRequest, registry: GuardRegistry) -> RiskPolicy:
    """从快照恢复策略。"""
    from src.apps.core.guard.services.policy import policy_from_dict

    data = request.policy_snapshot
    if isinstance(data, Mapping):
        return policy_from_dict(data)
    return RiskPolicy(outcome="approval")


def _clear_request_indexes(request: GuardRequest) -> None:
    """清空请求全部待办索引。"""
    for stage in request.stages.filter(revision=request.revision):
        clear_stage_index(stage)


def _requester_recipients(request: GuardRequest) -> tuple[int, ...]:
    """发起人收件人。"""
    return (request.requester_user_id,) if request.requester_user_id else ()


def _super_admin_ids() -> tuple[int, ...]:
    """超管收件人。"""
    from src.apps.core.guard.services.identity import users_with_role

    return tuple(sorted(users_with_role("super_admin")))


def _is_super_admin(user_id: int) -> bool:
    """判断用户是否为超级管理员。"""
    from src.apps.core.guard.services.identity import user_is_enabled, users_with_role

    return user_is_enabled(user_id) and user_id in users_with_role("super_admin")


def _resolve_stage_notifications(
    request: GuardRequest,
    stage: GuardStage,
    actor_user_id: int,
) -> None:
    """把当前阶段其他候选人的待办消息标记为已处理。"""
    try:
        from src.apps.message.services.notification_service import NotificationService

        NotificationService.resolve_by_correlation(
            f"guard:{request.id}:stage:{stage.index}",
            except_user_ids=(actor_user_id,),
            resolved_by_id=actor_user_id,
        )
    except Exception as exc:
        Log.warning(f"Guard 待办消息已处理同步失败 {request.id}: {exc}")


def _publish(
    event_type: str,
    request: GuardRequest,
    kind: GuardKindSpec,
    *,
    recipients: tuple[int, ...] = (),
    stage_index: int | None = None,
    reason: str = "",
) -> None:
    """发布审批事件。"""
    from src.apps.core.guard.presentation import render_headline_for_kind

    risk = Risk.parse(request.risk)
    headline_text = render_headline_for_kind(
        kind.id,
        request.payload,
        risk,
        fallback_summary=request.summary,
    )
    publish_guard_event(
        event_type,
        guard_id=str(request.id),
        subsystem="approval",
        kind=kind,
        scope=scope_from_request(request),
        risk=risk,
        status=request.status,
        revision=request.revision,
        actor_user_id=request.requester_user_id,
        requester_user_id=request.requester_user_id,
        recipients=recipients,
        summary=request.summary,
        link=(
            f"/guard/act/{request.id}"
            if event_type == "guard.confirmation_required"
            else f"/guard?request={request.id}"
        ),
        stage_index=stage_index,
        headline=headline_text,
    )


def _audit(action_id: str, actor_user_id: int | None, payload: dict[str, object]) -> None:
    """写审计。"""
    try:
        from src.apps.core.audit.publisher import default_audit_publisher

        default_audit_publisher.write(
            action_id=action_id,
            actor=actor_user_id,
            payload=payload,
        )
    except Exception as exc:
        Log.warning(f"Guard 审批审计写入失败 {action_id}: {exc}")
