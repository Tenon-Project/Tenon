"""Confirm / Approval 路由与降级链。"""
from __future__ import annotations

from dataclasses import dataclass, field

from src.apps.core.guard.config import get_preset
from src.apps.core.guard.contracts import (
    ActorKind,
    ConfirmStrength,
    GuardActor,
    GuardKindSpec,
    GuardUnresolvable,
    Mode,
    Outcome,
    Risk,
    RiskPolicy,
    ScopeRef,
)
from src.apps.core.guard.registry import GuardRegistry
from src.apps.core.guard.services.reviewers import resolve_sources
from src.util.logger import Log

TEAM_APPROVAL_PRESETS = frozenset({"small_team", "standard", "strict"})


@dataclass(frozen=True)
class ResolvedStage:
    """解析后的审批阶段。"""

    index: int
    sources: tuple[object, ...]
    candidates: frozenset[int]
    required: int
    quorum: str


@dataclass(frozen=True)
class RouteDecision:
    """路由结果。"""

    outcome: Outcome
    mode: Mode
    degraded_from: Outcome | None = None
    reason: str = ""
    stages: tuple[ResolvedStage, ...] = field(default=())


def route(
    *,
    kind: GuardKindSpec,
    risk: Risk,
    scope: ScopeRef | None,
    actor: GuardActor,
    policy: RiskPolicy,
    registry: GuardRegistry,
    preset: str | None = None,
) -> RouteDecision:
    """按策略决定放行、确认或团队审批。"""
    name = preset or get_preset()
    outcome = Outcome(policy.outcome)
    if outcome == Outcome.APPROVAL:
        if name not in TEAM_APPROVAL_PRESETS:
            return RouteDecision(
                outcome=Outcome.CONFIRM,
                mode=_mode_for_actor(actor, is_confirm=True),
                degraded_from=Outcome.APPROVAL,
                reason="personal_preset_uses_confirm",
            )
        stages, resolvable, reason = _resolve_stages(
            kind=kind,
            scope=scope,
            policy=policy,
            actor=actor,
            registry=registry,
        )
        if resolvable:
            return RouteDecision(
                outcome=Outcome.APPROVAL,
                mode=Mode.ASYNC,
                stages=stages,
            )
        Log.info(f"Guard 审批阶段不可解析: kind={kind.id} reason={reason}")
        if policy.degrade in {"full", "to_confirm"}:
            return RouteDecision(
                outcome=Outcome.CONFIRM,
                mode=_mode_for_actor(actor, is_confirm=True),
                degraded_from=Outcome.APPROVAL,
                reason=f"unresolvable:{reason}",
            )
        if policy.degrade == "full" and risk <= Risk.LOW:
            return RouteDecision(
                outcome=Outcome.PASS,
                mode=Mode.INTERACTIVE,
                degraded_from=Outcome.APPROVAL,
                reason=f"unresolvable_low_risk:{reason}",
            )
        raise GuardUnresolvable(
            f"审批人无法解析且策略禁止降级：{reason}。请管理员为该资源范围配置审批人。"
        )

    if outcome == Outcome.CONFIRM:
        mode = _mode_for_actor(actor, is_confirm=True)
        return RouteDecision(outcome=Outcome.CONFIRM, mode=mode)

    if outcome == Outcome.PASS:
        return RouteDecision(outcome=Outcome.PASS, mode=Mode.INTERACTIVE)

    raise GuardUnresolvable("策略返回了未知路由结果")


def _mode_for_actor(actor: GuardActor, *, is_confirm: bool) -> Mode:
    """交互式用户原地确认，自动化走异步。"""
    if not is_confirm:
        return Mode.ASYNC
    if actor.kind in {ActorKind.AUTOMATION, ActorKind.PLUGIN_WORKER}:
        return Mode.ASYNC
    return Mode.INTERACTIVE


def _resolve_stages(
    *,
    kind: GuardKindSpec,
    scope: ScopeRef | None,
    policy: RiskPolicy,
    actor: GuardActor,
    registry: GuardRegistry,
) -> tuple[tuple[ResolvedStage, ...], bool, str]:
    """解析每个阶段的动态候选人。"""
    if not policy.stages:
        return (), False, "strategy_has_no_stages"
    requester = actor.user_id
    resolved: list[ResolvedStage] = []
    for index, stage in enumerate(policy.stages):
        candidates = resolve_sources(
            stage.sources,
            scope,
            registry,
            {"kind_id": kind.id, "requester_user_id": requester},
        )
        if requester is not None and not policy.allow_self_approval:
            candidates = frozenset(item for item in candidates if item != requester)
        resolved.append(
            ResolvedStage(
                index=index,
                sources=stage.sources,
                candidates=candidates,
                required=stage.required,
                quorum=stage.quorum,
            )
        )
        if len(candidates) < stage.required:
            union = set()
            for item in policy.stages:
                union.update(
                    resolve_sources(
                        item.sources,
                        scope,
                        registry,
                        {"kind_id": kind.id, "requester_user_id": requester},
                    )
                )
            if requester is not None and not policy.allow_self_approval:
                union.discard(requester)
            if len(union) >= max(
                [item.required for item in resolved]
                + [s.required for s in policy.stages]
            ):
                merged = tuple(
                    ResolvedStage(
                        index=idx,
                        sources=item.sources,
                        candidates=frozenset(union),
                        required=item.required,
                        quorum=item.quorum,
                    )
                    for idx, item in enumerate(policy.stages)
                )
                return merged, True, "same_user_may_satisfy_multiple_stages"
            return tuple(resolved), False, f"stage_{index}_insufficient"
    return tuple(resolved), True, ""


def confirm_strength_for(policy: RiskPolicy) -> ConfirmStrength:
    """返回策略要求的确认强度。"""
    return policy.confirm_strength
