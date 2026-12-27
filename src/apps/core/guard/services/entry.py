"""Guard 唯一入口：preflight / submit / confirm / consume_receipt。"""
from __future__ import annotations

import dataclasses
from collections.abc import Mapping
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.core.guard.canonical import normalized_payload, payload_hash as compute_hash
from src.apps.core.guard.config import (
    get_challenge_ttl_seconds,
    get_offline_ticket_ttl_seconds,
    get_receipt_ttl_seconds,
)
from src.apps.core.guard.contracts import (
    ActorKind,
    ConfirmStrength,
    ConfirmationStatus,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardKindSpec,
    GuardReceipt,
    GuardStatus,
    GuardUnresolvable,
    Mode,
    Outcome,
    PreflightResult,
    PreviewBundle,
    RequestStatus,
    Risk,
    ScopeRef,
    StageProgress,
    SubmitResult,
)
from src.apps.core.guard.models import (
    GuardConfirmation,
    GuardDecisionLog,
    GuardRequest,
)
from src.apps.core.guard.presentation import (
    confirmation_phrase,
    plugin_card_ui_for_kind,
    preview_to_dict,
    render_headline_for_kind,
    render_headline_text,
)
from src.apps.core.guard.preview_schema import sanitize_preview_bundle
from src.apps.core.guard.registry import GuardRegistry, default_guard_registry
from src.apps.core.guard.services import grants, receipts
from src.apps.core.guard.services.events import publish_guard_event
from src.apps.core.guard.services.policy import resolve_policy
from src.apps.core.guard.services.risk import assess_risk, assess_risk_async
from src.apps.core.guard.services.routing import RouteDecision, route
from src.util.logger import Log

#: 允许业务回报结果的审批状态；失效/取消/终态不得被迟到的业务回报覆盖。
_REPORTABLE_REQUEST_STATUSES = frozenset(
    {RequestStatus.APPROVED.value, RequestStatus.DISPATCHED.value}
)
_REPORTABLE_CONFIRMATION_STATUSES = frozenset(
    {
        ConfirmationStatus.CONFIRMED.value,
        ConfirmationStatus.COOLING.value,
        ConfirmationStatus.DISPATCHED.value,
    }
)


def _grantable_lifetimes(actor: GuardActor) -> list[str]:
    """根据用户角色与预设收敛允许的预授权期限列表。"""
    lifetimes = ["session", "until"]
    if actor.user_id is None:
        return lifetimes
    from src.apps.core.authz.service import default_authorization_service as authz
    from src.apps.core.guard.config import get_preset
    from src.apps.user_manager.models import User

    user = User.objects.filter(id=int(actor.user_id), disable=False).first()
    if user is not None and get_preset() != "strict" and authz.is_superuser(user):
        lifetimes.append("forever")
    return lifetimes


def _scope_key(scope: ScopeRef | None) -> tuple[object, ...]:
    """把范围链转换为可比较的元组。"""
    if scope is None:
        return ()
    return (scope.kind, scope.id, _scope_key(scope.parent))


def _publish_row_event(
    row: GuardRequest | GuardConfirmation,
    *,
    event_type: str,
    status: str,
) -> None:
    """为审批/确认行发布终态事件；插件类型未加载时安全跳过。"""
    try:
        kind = default_guard_registry().get_kind(row.kind_id)
    except Exception:
        return
    is_confirmation = isinstance(row, GuardConfirmation)
    scope = GuardEntry._scope_from_row(row.scope_kind, row.scope_id)
    requester_user_id = (
        row.owner_user_id if is_confirmation else row.requester_user_id
    )
    actor_user_id = (
        row.actor_user_id if is_confirmation else row.requester_user_id
    )
    risk = Risk.parse(row.risk)
    headline_text = render_headline_for_kind(
        kind.id,
        row.payload,
        risk,
        fallback_summary=row.summary,
    )
    publish_guard_event(
        event_type,
        guard_id=str(row.id),
        subsystem="confirm" if is_confirmation else "approval",
        kind=kind,
        scope=scope,
        risk=risk,
        status=status,
        revision=row.revision,
        actor_user_id=actor_user_id,
        requester_user_id=requester_user_id,
        recipients=(requester_user_id,) if requester_user_id else (),
        summary=row.summary,
        link=(
            f"/guard?confirmation={row.id}"
            if is_confirmation
            else f"/guard?request={row.id}"
        ),
        headline=headline_text,
    )


class GuardEntry:
    """Guard 统一入口。"""

    def __init__(self, registry: GuardRegistry | None = None):
        """绑定 Guard 类型注册表；缺省使用全局默认注册表。"""
        self._registry = registry or default_guard_registry()

    @property
    def registry(self) -> GuardRegistry:
        """返回注册表。"""
        return self._registry

    def preflight(self, intent: GuardIntent, actor: GuardActor) -> PreflightResult:
        """预检并返回放行回执、确认挑战或审批要求。"""
        kind = self._registry.get_kind(intent.kind_id)
        self._validate_payload(kind, intent.payload)
        handlers = self._registry.handlers_for(kind)
        scope = self._resolve_scope(kind, handlers, intent)
        risk, findings = assess_risk(
            kind,
            intent.payload,
            actor,
            self._registry,
            intent.declared_risk,
        )
        if self._registry.async_assessors_for(kind) and risk != Risk.NONE:
            async_risk, async_findings = assess_risk_async(
                kind,
                intent.payload,
                actor,
                self._registry,
            )
            if async_risk > risk:
                risk = async_risk
            findings = findings + async_findings
        policy = resolve_policy(kind, risk, scope)
        grantable_info: dict[str, object] | None = (
            {
                "lifetimes": _grantable_lifetimes(actor),
                "scope_label": scope.kind if scope else "system",
            }
            if policy.grantable
            else None
        )
        bundle = self._preview(kind, handlers, intent.payload, risk)
        plugin_card_ui = plugin_card_ui_for_kind(kind)
        digest = compute_hash(intent.payload)
        summary = self._summary(kind, handlers, intent.payload)

        if risk == Risk.NONE:
            with transaction.atomic():
                log = self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.PASS,
                    payload_hash=digest,
                    reason="risk_none",
                    summary=summary,
                )
                receipt = receipts.issue_receipt(
                    guard_id=str(log.id),
                    kind_id=kind.id,
                    payload_hash=digest,
                    revision=1,
                    actor_user_id=actor.user_id,
                    subsystem="decision",
                    scope=scope,
                    ttl_seconds=get_receipt_ttl_seconds(),
                )
            return PreflightResult(
                outcome=Outcome.PASS,
                risk=risk,
                risk_explanations=findings,
                confirm_strength=None,
                cooldown_seconds=0,
                challenge_id="",
                payload_hash=digest,
                grant_hit=None,
                degraded_from=None,
                preview=bundle,
                receipt=receipt,
                kind_id=kind.id,
                confirm_phrase=None,
                grantable=grantable_info,
                plugin_card_ui=plugin_card_ui,
            )

        grant_match = None
        if policy.grantable:
            grant_match = grants.match_grant(
                kind,
                intent.payload,
                scope,
                actor,
                risk,
                session_ref=actor.session_ref,
            )
        if grant_match is not None:
            with transaction.atomic():
                log = self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.PASS,
                    payload_hash=digest,
                    reason="grant_hit",
                    summary=summary,
                    grant_id=grant_match.grant.id,
                )
                if not grants.record_hit(grant_match.grant, str(log.id), digest):
                    raise GuardDenied("一次性预授权已被消费，请重新发起")
                receipt = receipts.issue_receipt(
                    guard_id=str(log.id),
                    kind_id=kind.id,
                    payload_hash=digest,
                    revision=1,
                    actor_user_id=actor.user_id,
                    subsystem="decision",
                    scope=scope,
                    ttl_seconds=get_receipt_ttl_seconds(),
                )
            return PreflightResult(
                outcome=Outcome.PASS,
                risk=risk,
                risk_explanations=findings,
                confirm_strength=None,
                cooldown_seconds=0,
                challenge_id="",
                payload_hash=digest,
                grant_hit=str(grant_match.grant.id),
                degraded_from=None,
                preview=bundle,
                receipt=receipt,
                kind_id=kind.id,
                confirm_phrase=None,
                grantable=grantable_info,
                plugin_card_ui=plugin_card_ui,
            )

        decision = route(
            kind=kind,
            risk=risk,
            scope=scope,
            actor=actor,
            policy=policy,
            registry=self._registry,
        )
        if decision.outcome == Outcome.PASS:
            with transaction.atomic():
                log = self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.PASS,
                    payload_hash=digest,
                    reason=decision.reason or "policy_pass",
                    summary=summary,
                    degraded_from=decision.degraded_from,
                )
                receipt = receipts.issue_receipt(
                    guard_id=str(log.id),
                    kind_id=kind.id,
                    payload_hash=digest,
                    revision=1,
                    actor_user_id=actor.user_id,
                    subsystem="decision",
                    scope=scope,
                    ttl_seconds=get_receipt_ttl_seconds(),
                )
            if decision.degraded_from is not None:
                self._publish_degraded(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    guard_id=str(log.id),
                    summary=summary,
                    bundle=bundle,
                )
            return PreflightResult(
                outcome=Outcome.PASS,
                risk=risk,
                risk_explanations=findings,
                confirm_strength=None,
                cooldown_seconds=0,
                challenge_id="",
                payload_hash=digest,
                grant_hit=None,
                degraded_from=decision.degraded_from,
                preview=bundle,
                receipt=receipt,
                kind_id=kind.id,
                confirm_phrase=None,
                grantable=grantable_info,
                plugin_card_ui=plugin_card_ui,
            )

        if decision.outcome == Outcome.CONFIRM:
            confirmation = self._create_confirmation(
                kind=kind,
                intent=intent,
                actor=actor,
                scope=scope,
                risk=risk,
                decision=decision,
                policy=policy,
                digest=digest,
                summary=summary,
                bundle=bundle,
                mode=decision.mode,
            )
            if decision.degraded_from is not None:
                self._publish_degraded(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    guard_id=str(confirmation.id),
                    summary=summary,
                    bundle=bundle,
                )
            with transaction.atomic():
                self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.CONFIRM,
                    payload_hash=digest,
                    reason=decision.reason or "confirm",
                    summary=summary,
                    degraded_from=decision.degraded_from,
                )
            resolved_strength = ConfirmStrength(confirmation.strength)
            phrase = (
                confirmation_phrase(kind, intent.payload)
                if resolved_strength == ConfirmStrength.TYPE_PHRASE
                else None
            )
            return PreflightResult(
                outcome=Outcome.CONFIRM,
                risk=risk,
                risk_explanations=findings,
                confirm_strength=resolved_strength,
                cooldown_seconds=confirmation.cooldown_seconds,
                challenge_id=str(confirmation.id),
                payload_hash=digest,
                grant_hit=None,
                degraded_from=decision.degraded_from,
                preview=bundle,
                step_up_required=confirmation.step_up_required,
                kind_id=kind.id,
                confirm_phrase=phrase,
                grantable=grantable_info,
                plugin_card_ui=plugin_card_ui,
            )

        if decision.outcome == Outcome.APPROVAL:
            with transaction.atomic():
                self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.APPROVAL,
                    payload_hash=digest,
                    reason=decision.reason or "approval_required",
                    summary=summary,
                    degraded_from=decision.degraded_from,
                )
            return PreflightResult(
                outcome=Outcome.APPROVAL,
                risk=risk,
                risk_explanations=findings,
                confirm_strength=None,
                cooldown_seconds=0,
                challenge_id="",
                payload_hash=digest,
                grant_hit=None,
                degraded_from=decision.degraded_from,
                preview=bundle,
                kind_id=kind.id,
                confirm_phrase=None,
                grantable=grantable_info,
                plugin_card_ui=plugin_card_ui,
            )

        raise GuardDenied("策略拒绝该操作")

    def confirm(
        self,
        challenge_id: str,
        *,
        actor_user_id: int,
        phrase: str = "",
        step_up_method: str = "",
        confirmed_via: str = "host_ui",
        ticket_revision: int | None = None,
        now=None,
    ) -> GuardReceipt:
        """确认交互式挑战并签发回执。"""
        moment = now or timezone.now()
        with transaction.atomic():
            confirmation = (
                GuardConfirmation.objects.select_for_update()
                .filter(id=challenge_id)
                .first()
            )
            if confirmation is None:
                raise GuardDenied("确认挑战不存在")
            if confirmation.owner_user_id != actor_user_id:
                raise GuardDenied("确认挑战不属于当前用户")
            if ticket_revision is not None and (
                confirmation.revision != ticket_revision
                or confirmation.status != ConfirmationStatus.CHALLENGED.value
            ):
                raise GuardDenied("确认链接已失效")
            if confirmation.status == ConfirmationStatus.EXPIRED.value:
                raise GuardDenied("确认挑战已过期")
            if confirmation.receipt_consumed_at is not None:
                raise GuardDenied("该确认已使用")
            if confirmation.status not in {
                ConfirmationStatus.CHALLENGED.value,
                ConfirmationStatus.CONFIRMED.value,
            }:
                raise GuardDenied("确认挑战状态不允许操作")
            if (
                confirmation.challenge_expires_at is not None
                and moment > confirmation.challenge_expires_at
            ):
                # 事务内写 expired 会随 GuardDenied 一起回滚；真实收敛由
                # guard.confirmation_expire 调度任务统一完成。
                raise GuardDenied("确认挑战已过期")

            kind = self._registry.get_kind(confirmation.kind_id)
            self._verify_strength(
                kind=kind,
                confirmation=confirmation,
                phrase=phrase,
                step_up_method=step_up_method,
            )
            cooldown_until = moment + timedelta(
                seconds=max(0, confirmation.cooldown_seconds)
            )
            confirmation.status = ConfirmationStatus.CONFIRMED.value
            confirmation.confirmed_at = moment
            confirmation.confirmed_via = confirmed_via
            confirmation.step_up_method = step_up_method
            confirmation.cooldown_until = cooldown_until
            confirmation.save(
                update_fields=[
                    "status",
                    "confirmed_at",
                    "confirmed_via",
                    "step_up_method",
                    "cooldown_until",
                    "updated_at",
                ]
            )
            self._audit(
                "guard.confirm",
                actor_user_id,
                {
                    "confirmation_id": str(confirmation.id),
                    "kind_id": confirmation.kind_id,
                },
            )
            ttl = get_receipt_ttl_seconds() + max(0, confirmation.cooldown_seconds)
            if confirmation.mode == Mode.ASYNC.value:
                from src.apps.core.guard.services.dispatch import (
                    enqueue_confirmation_execute,
                )

                enqueue_confirmation_execute(
                    guard_id=str(confirmation.id),
                    kind_id=confirmation.kind_id,
                    payload_hash=confirmation.payload_hash,
                    revision=confirmation.revision,
                    next_attempt_at=confirmation.cooldown_until,
                )
            return receipts.issue_receipt(
                guard_id=str(confirmation.id),
                kind_id=confirmation.kind_id,
                payload_hash=confirmation.payload_hash,
                revision=confirmation.revision,
                actor_user_id=confirmation.actor_user_id,
                subsystem="confirm",
                scope=self._scope_from_row(confirmation.scope_kind, confirmation.scope_id),
                ttl_seconds=ttl,
                now=moment,
            )

    def consume_receipt(
        self,
        token: str,
        *,
        kind_id: str,
        payload: Mapping[str, object],
        user_id: int | None,
        scope: ScopeRef | None = None,
    ) -> GuardReceipt:
        """核销回执；范围默认由类型解析器从 payload 推导。"""
        if scope is None:
            kind = self._registry.get_kind(kind_id)
            handlers = self._registry.handlers_for(kind)
            try:
                scope = handlers.resolve_scope(payload)
            except AttributeError:
                scope = None
            if scope is not None and not isinstance(scope, ScopeRef):
                raise ValueError("resolve_scope 必须返回 ScopeRef 或 None")
        return receipts.consume_receipt(
            token,
            kind_id=kind_id,
            payload=payload,
            user_id=user_id,
            scope=scope,
        )

    @staticmethod
    def _enqueue_assessing(request) -> None:
        """提交后把异步风险评估交给 worker。"""
        request_id = str(request.id)

        def _enqueue() -> None:
            """事务提交后向审批队列投递 guard.assess 评估任务。"""
            from src.apps.workers.task_queue import TaskQueue

            TaskQueue.enqueue(
                queue="approval",
                task_type="guard.assess",
                payload={"request_id": request_id},
                idempotency_key=f"guard-assess:{request_id}",
            )

        transaction.on_commit(_enqueue)

    def submit(
        self,
        intent: GuardIntent,
        actor: GuardActor,
        *,
        idempotency_key: str = "",
        now=None,
    ) -> SubmitResult:
        """异步发起：放行、离线确认或团队审批。"""
        moment = now or timezone.now()
        kind = self._registry.get_kind(intent.kind_id)
        self._validate_payload(kind, intent.payload)
        handlers = self._registry.handlers_for(kind)
        scope = self._resolve_scope(kind, handlers, intent)
        risk, findings = assess_risk(
            kind,
            intent.payload,
            actor,
            self._registry,
            intent.declared_risk,
        )
        policy = resolve_policy(kind, risk, scope)
        digest = compute_hash(intent.payload)
        summary = self._summary(kind, handlers, intent.payload)
        key = (idempotency_key or intent.idempotency_key).strip()
        if not key:
            raise ValueError("异步发起必须提供 idempotency_key")

        existing = GuardRequest.objects.filter(
            kind_id=kind.id,
            idempotency_key=key,
        )
        if actor.user_id is None:
            existing = existing.filter(requester_automation_ref=actor.automation_ref)
        else:
            existing = existing.filter(requester_user_id=actor.user_id)
        existing = existing.first()
        if existing is not None:
            if existing.payload_hash != digest:
                raise GuardDenied("幂等键已用于不同的操作内容")
            return SubmitResult(
                outcome=Outcome.APPROVAL,
                guard_id=str(existing.id),
                status=existing.status,
            )
        existing_confirmation = GuardConfirmation.objects.filter(
            kind_id=kind.id,
            idempotency_key=key,
        )
        if actor.user_id is None:
            existing_confirmation = existing_confirmation.filter(
                automation_ref=actor.automation_ref,
            )
        else:
            existing_confirmation = existing_confirmation.filter(
                actor_user_id=actor.user_id,
            )
        existing_confirmation = existing_confirmation.first()
        if existing_confirmation is not None:
            if existing_confirmation.payload_hash != digest:
                raise GuardDenied("幂等键已用于不同的操作内容")
            return SubmitResult(
                outcome=Outcome.CONFIRM,
                guard_id=str(existing_confirmation.id),
                status=existing_confirmation.status,
            )

        async_specs = self._registry.async_assessors_for(kind)
        if async_specs and risk != Risk.NONE:
            if actor.kind in {ActorKind.AUTOMATION, ActorKind.PLUGIN_WORKER}:
                deferred_decision = route(
                    kind=kind,
                    risk=risk,
                    scope=scope,
                    actor=actor,
                    policy=policy,
                    registry=self._registry,
                )
                if deferred_decision.outcome is Outcome.APPROVAL:
                    from src.apps.core.guard.approval.service import create_request

                    request = create_request(
                        kind=kind,
                        intent=intent,
                        actor=actor,
                        scope=scope,
                        risk=risk,
                        decision=deferred_decision,
                        policy=policy,
                        payload_hash=digest,
                        summary=summary,
                        idempotency_key=key,
                        now=moment,
                        registry=self._registry,
                        defer_assessing=True,
                    )
                    if request.status != RequestStatus.ASSESSING.value:
                        # 幂等键命中已在评估/已定级的请求：直接复用当前状态。
                        return SubmitResult(
                            outcome=Outcome.APPROVAL,
                            guard_id=str(request.id),
                            status=request.status,
                        )
                    with transaction.atomic():
                        self._write_decision(
                            kind=kind,
                            actor=actor,
                            scope=scope,
                            risk=risk,
                            outcome=Outcome.APPROVAL,
                            payload_hash=digest,
                            reason="async_assessing",
                            summary=summary,
                        )
                    self._enqueue_assessing(request)
                    return SubmitResult(
                        outcome=Outcome.APPROVAL,
                        guard_id=str(request.id),
                        status=RequestStatus.ASSESSING.value,
                    )
                Log.warning(
                    f"Guard 异步评估器在非审批路由下跳过: kind={kind.id}"
                )
            else:
                async_risk, _findings = assess_risk_async(
                    kind,
                    intent.payload,
                    actor,
                    self._registry,
                )
                if async_risk > risk:
                    risk = async_risk
                    policy = resolve_policy(kind, risk, scope)

        if risk == Risk.NONE:
            with transaction.atomic():
                log = self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.PASS,
                    payload_hash=digest,
                    reason="risk_none",
                    summary=summary,
                )
            return SubmitResult(outcome=Outcome.PASS, guard_id=str(log.id), status="pass")

        grant_match = None
        if policy.grantable:
            grant_match = grants.match_grant(
                kind,
                intent.payload,
                scope,
                actor,
                risk,
                session_ref=actor.session_ref,
            )
        if grant_match is not None:
            with transaction.atomic():
                log = self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.PASS,
                    payload_hash=digest,
                    reason="grant_hit",
                    summary=summary,
                    grant_id=grant_match.grant.id,
                )
                if not grants.record_hit(grant_match.grant, str(log.id), digest):
                    raise GuardDenied("一次性预授权已被消费，请重新发起")
            return SubmitResult(outcome=Outcome.PASS, guard_id=str(log.id), status="pass")

        decision = route(
            kind=kind,
            risk=risk,
            scope=scope,
            actor=actor,
            policy=policy,
            registry=self._registry,
        )
        if decision.outcome == Outcome.PASS:
            with transaction.atomic():
                log = self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.PASS,
                    payload_hash=digest,
                    reason=decision.reason or "policy_pass",
                    summary=summary,
                    degraded_from=decision.degraded_from,
                )
            if decision.degraded_from is not None:
                self._publish_degraded(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    guard_id=str(log.id),
                    summary=summary,
                    bundle=self._preview(kind, handlers, intent.payload, risk),
                )
            return SubmitResult(outcome=Outcome.PASS, guard_id=str(log.id), status="pass")

        if decision.outcome == Outcome.CONFIRM:
            preview_bundle = self._preview(kind, handlers, intent.payload, risk)
            confirmation = self._create_confirmation(
                kind=kind,
                intent=intent,
                actor=actor,
                scope=scope,
                risk=risk,
                decision=decision,
                policy=policy,
                digest=digest,
                summary=summary,
                bundle=preview_bundle,
                # submit 是异步发起语义：业务对象已经落库等待，确认完成后
                # 必须由 outbox 执行，而不是让调用方再拿回执同步提交。
                mode=Mode.ASYNC,
                idempotency_key=key,
            )
            if decision.degraded_from is not None:
                self._publish_degraded(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    guard_id=str(confirmation.id),
                    summary=summary,
                    bundle=preview_bundle,
                )
            with transaction.atomic():
                self._write_decision(
                    kind=kind,
                    actor=actor,
                    scope=scope,
                    risk=risk,
                    outcome=Outcome.CONFIRM,
                    payload_hash=digest,
                    reason=decision.reason or "confirm",
                    summary=summary,
                    degraded_from=decision.degraded_from,
                )
            return SubmitResult(
                outcome=Outcome.CONFIRM,
                guard_id=str(confirmation.id),
                status=confirmation.status,
            )

        from src.apps.core.guard.approval.service import create_request

        try:
            request = create_request(
                kind=kind,
                intent=intent,
                actor=actor,
                scope=scope,
                risk=risk,
                decision=decision,
                policy=policy,
                payload_hash=digest,
                summary=summary,
                idempotency_key=key,
                now=moment,
                registry=self._registry,
            )
        except IntegrityError:
            existing = GuardRequest.objects.filter(
                kind_id=kind.id,
                idempotency_key=key,
            )
            if actor.user_id is None:
                existing = existing.filter(requester_automation_ref=actor.automation_ref)
            else:
                existing = existing.filter(requester_user_id=actor.user_id)
            existing = existing.first()
            if existing is None:
                raise
            return SubmitResult(
                outcome=Outcome.APPROVAL,
                guard_id=str(existing.id),
                status=existing.status,
            )
        with transaction.atomic():
            self._write_decision(
                kind=kind,
                actor=actor,
                scope=scope,
                risk=risk,
                outcome=Outcome.APPROVAL,
                payload_hash=digest,
                reason=decision.reason or "approval_required",
                summary=summary,
                degraded_from=decision.degraded_from,
            )
        return SubmitResult(
            outcome=Outcome.APPROVAL,
            guard_id=str(request.id),
            status=request.status,
        )

    def cancel_confirmation(self, confirmation_id: str, actor_user_id: int) -> None:
        """取消冷静期内的确认。"""
        with transaction.atomic():
            confirmation = (
                GuardConfirmation.objects.select_for_update()
                .filter(id=confirmation_id)
                .first()
            )
            if confirmation is None:
                raise GuardDenied("确认记录不存在")
            if confirmation.actor_user_id != actor_user_id and confirmation.owner_user_id != actor_user_id:
                raise GuardDenied("无权取消该确认")
            if confirmation.receipt_consumed_at is not None:
                raise GuardDenied("该确认已提交，无法取消")
            if confirmation.status not in {
                ConfirmationStatus.CHALLENGED.value,
                ConfirmationStatus.CONFIRMED.value,
                ConfirmationStatus.COOLING.value,
            }:
                raise GuardDenied("当前状态无法取消")
            confirmation.status = ConfirmationStatus.CANCELLED.value
            confirmation.save(update_fields=["status", "updated_at"])
            from src.apps.core.guard.models import GuardOutbox

            GuardOutbox.objects.filter(
                guard_id=confirmation.id,
                action="confirm_execute",
                status__in=("pending", "running"),
            ).update(
                status="cancelled",
                last_error="confirmation_cancelled",
                updated_at=timezone.now(),
            )
            from src.apps.core.guard.services.dispatch import enqueue_terminal

            enqueue_terminal(
                guard_id=str(confirmation.id),
                kind_id=confirmation.kind_id,
                payload_hash=confirmation.payload_hash,
                revision=confirmation.revision,
            )
            _publish_row_event(
                confirmation,
                event_type="guard.cancelled",
                status=ConfirmationStatus.CANCELLED.value,
            )

    def reissue_offline_ticket(self, confirmation_id: str, actor_user_id: int) -> dict[str, object]:
        """为当前用户自己仍处于 challenged 状态的异步确认重签一次性离线确认链接（U-13）。"""
        from src.apps.core.guard.config import get_offline_ticket_ttl_seconds
        from src.apps.core.guard.confirm.offline import issue_ticket

        confirmation = GuardConfirmation.objects.filter(id=confirmation_id).first()
        if confirmation is None:
            raise GuardDenied("确认记录不存在")
        if confirmation.actor_user_id != actor_user_id:
            raise GuardDenied("仅确认发起人本人可重新签发确认链接")
        if confirmation.mode != Mode.ASYNC.value:
            raise GuardDenied("仅异步确认支持离线确认链接")
        if confirmation.receipt_consumed_at is not None or confirmation.status != ConfirmationStatus.CHALLENGED.value:
            raise GuardDenied("当前确认状态不支持重新签发确认链接")
        now = timezone.now()
        if confirmation.challenge_expires_at is not None and confirmation.challenge_expires_at <= now:
            raise GuardDenied("确认记录已过期，请重新发起操作")
        ticket = issue_ticket(
            guard_id=str(confirmation.id),
            recipient_user_id=int(actor_user_id),
            revision=int(confirmation.revision),
        )
        if not ticket:
            raise GuardDenied("离线确认暂不可用")
        ttl = get_offline_ticket_ttl_seconds()
        return {
            "ticket": ticket,
            "url": f"/guard/act/{ticket}",
            "expires_in_seconds": ttl,
        }

    def report_result(
        self,
        guard_id: str,
        *,
        ok: bool,
        detail: Mapping[str, object] | None = None,
    ) -> str:
        """业务执行完成后回报结果。"""
        payload = dict(detail or {})
        with transaction.atomic():
            request = (
                GuardRequest.objects.select_for_update().filter(id=guard_id).first()
            )
            if request is not None:
                if request.status not in _REPORTABLE_REQUEST_STATUSES:
                    return request.status
                request.result = payload
                request.status = (
                    RequestStatus.SUCCEEDED.value if ok else RequestStatus.FAILED.value
                )
                request.dispatch_status = request.status
                request.save(
                    update_fields=["result", "status", "dispatch_status", "updated_at"]
                )
                _publish_row_event(
                    request,
                    event_type=(
                        "guard.executed"
                        if request.status == RequestStatus.SUCCEEDED.value
                        else "guard.failed"
                    ),
                    status=request.status,
                )
                return request.status
            confirmation = (
                GuardConfirmation.objects.select_for_update()
                .filter(id=guard_id)
                .first()
            )
            if confirmation is not None:
                if confirmation.status not in _REPORTABLE_CONFIRMATION_STATUSES:
                    return confirmation.status
                confirmation.result = payload
                confirmation.status = (
                    ConfirmationStatus.SUCCEEDED.value
                    if ok
                    else ConfirmationStatus.FAILED.value
                )
                confirmation.dispatch_status = confirmation.status
                confirmation.save(
                    update_fields=["result", "status", "dispatch_status", "updated_at"]
                )
                _publish_row_event(
                    confirmation,
                    event_type=(
                        "guard.executed"
                        if confirmation.status == ConfirmationStatus.SUCCEEDED.value
                        else "guard.failed"
                    ),
                    status=confirmation.status,
                )
                return confirmation.status
        raise GuardDenied("Guard 记录不存在")

    def get_status(self, guard_id: str) -> GuardStatus:
        """查询确认或审批状态。"""
        request = GuardRequest.objects.filter(id=guard_id).first()
        if request is not None:
            stages: list[StageProgress] = []
            for stage in request.stages.order_by("revision", "index"):
                if stage.revision != request.revision:
                    continue
                approved = stage.votes.filter(decision="approve").count()
                candidates = tuple(
                    sorted(
                        stage.inbox_entries.values_list("user_id", flat=True).distinct()
                    )
                )
                stages.append(
                    StageProgress(
                        index=stage.index,
                        status=stage.status,
                        required=stage.required,
                        approved=approved,
                        candidates=candidates,
                    )
                )
            return GuardStatus(
                guard_id=str(request.id),
                subsystem="approval",
                kind_id=request.kind_id,
                status=request.status,
                revision=request.revision,
                risk=Risk.parse(request.risk),
                scope=self._scope_from_row(request.scope_kind, request.scope_id),
                summary=request.summary,
                created_at=request.created_at,
                updated_at=request.updated_at,
                result=dict(request.result or {}),
                stages=tuple(stages),
            )
        confirmation = GuardConfirmation.objects.filter(id=guard_id).first()
        if confirmation is not None:
            return GuardStatus(
                guard_id=str(confirmation.id),
                subsystem="confirm",
                kind_id=confirmation.kind_id,
                status=confirmation.status,
                revision=confirmation.revision,
                risk=Risk.parse(confirmation.risk),
                scope=self._scope_from_row(confirmation.scope_kind, confirmation.scope_id),
                summary=confirmation.summary,
                created_at=confirmation.created_at,
                updated_at=confirmation.updated_at,
                result=dict(confirmation.result or {}),
            )
        raise GuardDenied("Guard 记录不存在")

    def _create_confirmation(
        self,
        *,
        kind: GuardKindSpec,
        intent: GuardIntent,
        actor: GuardActor,
        scope: ScopeRef | None,
        risk: Risk,
        decision: RouteDecision,
        policy,
        digest: str,
        summary: str,
        bundle: PreviewBundle | None,
        mode: Mode,
        idempotency_key: str = "",
    ) -> GuardConfirmation:
        """创建确认挑战。"""
        if mode == Mode.ASYNC and not kind.async_capable:
            raise GuardDenied("该操作类型不支持异步确认")
        now = timezone.now()
        cooldown = max(0, int(policy.cooldown_seconds or 0))
        strength = policy.confirm_strength
        if policy.step_up_required and strength == ConfirmStrength.TYPE_PHRASE:
            strength = ConfirmStrength.TYPE_PHRASE
        degraded_from_approval = decision.degraded_from == Outcome.APPROVAL
        from src.apps.core.guard.services.step_up import personal_approval_password_available

        personal_approval_fallback = (
            degraded_from_approval
            and decision.reason == "personal_preset_uses_confirm"
            and actor.kind == ActorKind.USER
            and policy.mfa_required is False
            and personal_approval_password_available()
        )
        if degraded_from_approval:
            # 审批无法解析而降级时，发起人自确认必须叠加二次验证。
            strength = ConfirmStrength.TYPE_PHRASE
            step_up_required = True
        else:
            step_up_required = bool(policy.step_up_required)
        if actor.user_id is None:
            from src.apps.core.guard.services.identity import first_super_admin_id

            owner_user_id = actor.owner_user_id or first_super_admin_id()
            if owner_user_id is None:
                raise GuardUnresolvable("自动化操作缺少可用负责人")
        else:
            owner_user_id = actor.user_id
        expiry_seconds = get_challenge_ttl_seconds()
        if mode == Mode.ASYNC:
            # 离线票据 TTL 可能长于交互挑战；异步确认至少要保持到票据失效。
            expiry_seconds = max(expiry_seconds, get_offline_ticket_ttl_seconds())
        with transaction.atomic():
            try:
                confirmation = GuardConfirmation.objects.create(
                    kind_id=kind.id,
                    actor_kind=actor.kind.value,
                    actor_user_id=actor.user_id,
                    actor_session_ref=actor.session_ref,
                    automation_ref=actor.automation_ref,
                    owner_user_id=owner_user_id,
                    scope_kind=scope.kind if scope else "",
                    scope_id=scope.id if scope else "",
                    risk=int(risk),
                    strength=strength.value,
                    step_up_required=step_up_required,
                    mfa_required=bool(policy.mfa_required or (degraded_from_approval and not personal_approval_fallback)),
                    personal_approval_password_fallback=personal_approval_fallback,
                    cooldown_seconds=cooldown,
                    payload=normalized_payload(intent.payload),
                    payload_hash=digest,
                    preview=preview_to_dict(bundle),
                    status=ConfirmationStatus.CHALLENGED.value,
                    mode=mode.value,
                    summary=summary[:255],
                    challenge_expires_at=now + timedelta(seconds=expiry_seconds),
                    idempotency_key=idempotency_key,
                )
            except IntegrityError:
                existing = GuardConfirmation.objects.filter(
                    kind_id=kind.id,
                    idempotency_key=idempotency_key,
                )
                if actor.user_id is None:
                    existing = existing.filter(automation_ref=actor.automation_ref)
                else:
                    existing = existing.filter(actor_user_id=actor.user_id)
                existing = existing.first()
                if existing is None:
                    raise
                return existing
        if mode == Mode.ASYNC and owner_user_id is not None:
            from src.apps.core.guard.confirm.offline import issue_ticket

            ticket = issue_ticket(
                guard_id=str(confirmation.id),
                recipient_user_id=owner_user_id,
                revision=confirmation.revision,
            )
            publish_guard_event(
                "guard.confirmation_required",
                guard_id=str(confirmation.id),
                subsystem="confirm",
                kind=kind,
                scope=scope,
                risk=risk,
                status=confirmation.status,
                revision=confirmation.revision,
                actor_user_id=actor.user_id,
                requester_user_id=owner_user_id,
                recipients=(owner_user_id,),
                summary=summary,
                link=f"/guard/act/{ticket}" if ticket else "",
                headline=render_headline_text(kind.id, bundle, fallback_summary=summary),
            )
        return confirmation

    def _verify_strength(
        self,
        *,
        kind: GuardKindSpec,
        confirmation: GuardConfirmation,
        phrase: str,
        step_up_method: str,
    ) -> None:
        """校验确认强度。"""
        strength = ConfirmStrength(confirmation.strength)
        if confirmation.step_up_required or strength == ConfirmStrength.STEP_UP:
            if not step_up_method:
                raise GuardDenied("该操作需要完成二次验证")
            if step_up_method == "password":
                from src.apps.core.guard.services.step_up import _mfa_required

                if confirmation.mfa_required is True or (
                    confirmation.personal_approval_password_fallback and _mfa_required(confirmation)
                ):
                    raise GuardDenied("该操作必须完成多因素验证")
        if strength == ConfirmStrength.TYPE_PHRASE:
            expected = confirmation_phrase(kind, confirmation.payload)
            if phrase.strip() != expected:
                raise GuardDenied("确认词不正确")

    def _write_decision(
        self,
        *,
        kind: GuardKindSpec,
        actor: GuardActor,
        scope: ScopeRef | None,
        risk: Risk,
        outcome: Outcome,
        payload_hash: str,
        reason: str,
        summary: str,
        grant_id=None,
        degraded_from: Outcome | None = None,
    ) -> GuardDecisionLog:
        """写入决策日志与审计。"""
        log = GuardDecisionLog.objects.create(
            kind_id=kind.id,
            actor_kind=actor.kind.value,
            actor_user_id=actor.user_id,
            actor_session_ref=actor.session_ref,
            automation_ref=actor.automation_ref,
            scope_kind=scope.kind if scope else "",
            scope_id=scope.id if scope else "",
            risk=int(risk),
            outcome=outcome.value,
            degraded_from=degraded_from.value if degraded_from else "",
            grant_id=grant_id,
            payload_hash=payload_hash,
            reason=reason,
            summary=summary[:255],
        )
        self._audit(
            "guard.decision",
            actor.user_id,
            {
                "guard_id": str(log.id),
                "kind_id": kind.id,
                "risk": int(risk),
                "outcome": outcome.value,
                "reason": reason,
            },
        )
        return log

    def _summary(self, kind: GuardKindSpec, handlers, payload: Mapping[str, object]) -> str:
        """调用类型摘要函数，失败时退回类型 id。"""
        try:
            text = handlers.summary(payload)
        except Exception as exc:
            Log.warning(f"Guard 类型 {kind.id} 的 summary 失败: {exc}")
            return kind.id
        return str(text or kind.id)[:255]

    def _preview(
        self,
        kind: GuardKindSpec,
        handlers,
        payload: Mapping[str, object],
        risk: Risk,
    ) -> PreviewBundle | None:
        """调用类型预览函数并执行清洗脱敏；插件模式允许为空。"""
        try:
            raw = handlers.preview(payload, risk)
        except AttributeError:
            return None
        except Exception as exc:
            Log.warning(f"Guard 类型 {kind.id} 的 preview 失败: {exc}")
            return None
        if raw is None:
            return None
        if not isinstance(raw, PreviewBundle):
            Log.warning(
                f"Guard 类型 {kind.id} 的 preview 返回非 PreviewBundle: {type(raw).__name__}"
            )
            return None
        try:
            return sanitize_preview_bundle(raw)
        except Exception as exc:
            Log.warning(f"Guard 类型 {kind.id} 的 preview 清洗失败: {exc}")
            return None

    def _resolve_scope(self, kind: GuardKindSpec, handlers, intent: GuardIntent) -> ScopeRef | None:
        """优先使用类型解析器；显式范围只能与解析结果一致。"""
        try:
            resolved = handlers.resolve_scope(intent.payload)
        except AttributeError:
            resolved = None
        if resolved is not None:
            if not isinstance(resolved, ScopeRef):
                raise ValueError("resolve_scope 必须返回 ScopeRef 或 None")
            if intent.scope is not None and _scope_key(intent.scope) != _scope_key(resolved):
                raise GuardDenied("显式范围与操作内容不一致")
            return resolved
        return intent.scope

    @staticmethod
    def _validate_payload(kind: GuardKindSpec, payload: Mapping[str, object]) -> None:
        """用类型声明的冻结 dataclass 或 JSON Schema 校验 payload。"""
        schema = kind.payload_schema
        if schema is None:
            return
        if isinstance(schema, Mapping):
            import jsonschema

            try:
                jsonschema.validate(dict(payload), dict(schema))
            except jsonschema.ValidationError as exc:
                raise ValueError(
                    f"payload 不符合 {kind.id} 的 schema: {exc.json_path or '$'}"
                ) from exc
            return
        if not dataclasses.is_dataclass(schema):
            return
        try:
            schema(**dict(payload))
        except TypeError as exc:
            raise ValueError(f"payload 不符合 {kind.id} 的 schema: {exc}") from exc

    @staticmethod
    def _scope_from_row(kind: str, scope_id: str) -> ScopeRef | None:
        """从存储列恢复单层范围。"""
        if not kind or not scope_id:
            return None
        return ScopeRef(kind=kind, id=scope_id)

    @staticmethod
    def _publish_degraded(
        *,
        kind: GuardKindSpec,
        actor: GuardActor,
        scope: ScopeRef | None,
        risk: Risk,
        guard_id: str,
        summary: str,
        bundle: PreviewBundle | None = None,
    ) -> None:
        """发布降级事件，通知管理员事后复核。"""
        publish_guard_event(
            "guard.degraded",
            guard_id=guard_id,
            subsystem="confirm",
            kind=kind,
            scope=scope,
            risk=risk,
            status="degraded",
            revision=1,
            actor_user_id=actor.user_id,
            requester_user_id=actor.user_id,
            recipients=(),
            summary=summary,
            link=f"/guard?confirmation={guard_id}",
            headline=render_headline_text(kind.id, bundle, fallback_summary=summary),
        )

    @staticmethod
    def _audit(action_id: str, actor_user_id: int | None, payload: dict[str, object]) -> None:
        """写注册式审计；审计失败不阻断主流程。"""
        try:
            from src.apps.core.audit.publisher import default_audit_publisher

            default_audit_publisher.write(
                action_id=action_id,
                actor=actor_user_id,
                payload=payload,
            )
        except Exception as exc:
            Log.warning(f"Guard 审计写入失败 {action_id}: {exc}")
