"""策略解析与四套预设。

解析顺序：范围覆盖 -> 管理员按类型/风险覆盖 -> 类型默认 -> 预设默认。
返回的策略会被序列化进审批单快照，之后配置变化不影响在途单。
"""
from __future__ import annotations

from collections.abc import Mapping

from src.apps.core.guard.config import get_preset
from src.apps.core.guard.contracts import (
    ConfirmStrength,
    GuardKindSpec,
    ReviewerSourceRef,
    Risk,
    RiskPolicy,
    ScopeRef,
    StagePolicy,
)

SCOPE_REVIEWERS = ReviewerSourceRef("scope_reviewers")
ROLE_ADMIN = ReviewerSourceRef("role", "admin")
ROLE_SUPER_ADMIN = ReviewerSourceRef("role", "super_admin")


def _confirm(
    strength: ConfirmStrength,
    cooldown: int = 0,
    *,
    step_up_required: bool = False,
) -> RiskPolicy:
    """构造确认策略。"""
    return RiskPolicy(
        outcome="confirm",
        confirm_strength=strength,
        step_up_required=step_up_required,
        cooldown_seconds=cooldown,
    )


def _approval(
    stages: tuple[StagePolicy, ...],
    *,
    degrade: str = "full",
    break_glass: bool = True,
    grantable: bool = True,
) -> RiskPolicy:
    """构造审批策略。"""
    return RiskPolicy(
        outcome="approval",
        confirm_strength=ConfirmStrength.CLICK,
        stages=stages,
        degrade=degrade,
        break_glass=break_glass,
        grantable=grantable,
    )


PRESET_POLICIES: dict[str, dict[Risk, RiskPolicy]] = {
    "personal": {
        Risk.NONE: RiskPolicy(outcome="pass"),
        Risk.LOW: RiskPolicy(outcome="pass"),
        Risk.MEDIUM: _confirm(ConfirmStrength.CLICK),
        Risk.HIGH: _confirm(
            ConfirmStrength.TYPE_PHRASE,
            cooldown=10,
            step_up_required=True,
        ),
        Risk.CRITICAL: _confirm(
            ConfirmStrength.TYPE_PHRASE,
            cooldown=10,
            step_up_required=True,
        ),
    },
    "small_team": {
        Risk.NONE: RiskPolicy(outcome="pass"),
        Risk.LOW: _confirm(ConfirmStrength.CLICK),
        Risk.MEDIUM: _confirm(ConfirmStrength.CLICK),
        Risk.HIGH: _confirm(ConfirmStrength.TYPE_PHRASE, step_up_required=True),
        Risk.CRITICAL: _approval(
            (
                StagePolicy(
                    sources=(SCOPE_REVIEWERS, ROLE_ADMIN),
                    quorum="n",
                    required=1,
                ),
            ),
        ),
    },
    "standard": {
        Risk.NONE: RiskPolicy(outcome="pass"),
        Risk.LOW: _confirm(ConfirmStrength.CLICK),
        Risk.MEDIUM: _confirm(ConfirmStrength.TYPE_PHRASE),
        Risk.HIGH: _approval(
            (StagePolicy(sources=(SCOPE_REVIEWERS,), quorum="n", required=1),),
        ),
        Risk.CRITICAL: _approval(
            (
                StagePolicy(sources=(SCOPE_REVIEWERS,), quorum="n", required=1),
                StagePolicy(sources=(ROLE_ADMIN,), quorum="n", required=1),
            ),
            degrade="to_confirm",
            grantable=False,
        ),
    },
    "strict": {
        Risk.NONE: RiskPolicy(outcome="pass"),
        Risk.LOW: _confirm(ConfirmStrength.CLICK),
        Risk.MEDIUM: _approval(
            (StagePolicy(sources=(SCOPE_REVIEWERS,), quorum="n", required=1),),
        ),
        Risk.HIGH: _approval(
            (
                StagePolicy(sources=(SCOPE_REVIEWERS,), quorum="n", required=1),
                StagePolicy(sources=(ROLE_ADMIN,), quorum="n", required=1),
            ),
            grantable=False,
        ),
        Risk.CRITICAL: _approval(
            (
                StagePolicy(sources=(SCOPE_REVIEWERS,), quorum="n", required=1),
                StagePolicy(sources=(ROLE_ADMIN,), quorum="n", required=1),
            ),
            degrade="none",
            break_glass=False,
            grantable=False,
        ),
    },
}


def preset_policy(risk: Risk, preset: str | None = None) -> RiskPolicy:
    """返回预设下某风险等级的默认策略。"""
    name = preset or get_preset()
    policies = PRESET_POLICIES.get(name)
    if policies is None:
        raise ValueError(f"未知 Guard 预设: {name}")
    return policies[Risk.parse(risk)]


def resolve_policy(
    kind: GuardKindSpec,
    risk: Risk,
    scope: ScopeRef | None,
) -> RiskPolicy:
    """解析最终策略。"""
    override = _scope_override(kind.id, risk, scope)
    if override is not None:
        return override
    if kind.default_policy is not None:
        declared = kind.default_policy.get(risk)
        if declared is not None:
            return declared
    return preset_policy(risk)


def _scope_override(
    kind_id: str,
    risk: Risk,
    scope: ScopeRef | None,
) -> RiskPolicy | None:
    """按范围链从具体到宽泛查找管理员覆盖。"""
    from src.apps.core.guard.models import GuardPolicyOverride

    chain: list[tuple[str, str]] = []
    if scope is not None:
        chain.extend((item.kind, item.id) for item in scope.chain())
    chain.append(("", ""))
    for scope_kind, scope_id in chain:
        row = (
            GuardPolicyOverride.objects.filter(
                kind_id=kind_id,
                risk=int(risk),
                scope_kind=scope_kind,
                scope_id=scope_id,
            )
            .order_by("-version")
            .first()
        )
        if row is not None:
            return policy_from_dict(row.policy)
    return None


def policy_to_dict(policy: RiskPolicy) -> dict[str, object]:
    """把策略序列化为快照结构。"""
    return {
        "outcome": policy.outcome,
        "confirm_strength": policy.confirm_strength.value,
        "step_up_required": policy.step_up_required,
        "mfa_required": policy.mfa_required,
        "cooldown_seconds": policy.cooldown_seconds,
        "stages": [
            {
                "sources": [source.to_dict() for source in stage.sources],
                "quorum": stage.quorum,
                "required": stage.required,
            }
            for stage in policy.stages
        ],
        "degrade": policy.degrade,
        "break_glass": policy.break_glass,
        "grantable": policy.grantable,
        "allow_self_approval": policy.allow_self_approval,
        "transfer": policy.transfer,
        "remind_after_hours": policy.remind_after_hours,
        "escalate_after_hours": policy.escalate_after_hours,
        "escalate_to": [source.to_dict() for source in policy.escalate_to],
    }


def policy_from_dict(data: Mapping[str, object]) -> RiskPolicy:
    """从快照结构恢复策略。"""
    stages_data = data.get("stages")
    stages: list[StagePolicy] = []
    if isinstance(stages_data, list):
        for item in stages_data:
            if not isinstance(item, Mapping):
                continue
            sources_data = item.get("sources")
            sources: list[ReviewerSourceRef] = []
            if isinstance(sources_data, list):
                for source in sources_data:
                    try:
                        sources.append(ReviewerSourceRef.parse(source))
                    except ValueError:
                        continue
            stages.append(
                StagePolicy(
                    sources=tuple(sources),
                    quorum=str(item.get("quorum") or "n"),
                    required=int(item.get("required") or 1),
                )
            )
    try:
        strength = ConfirmStrength(str(data.get("confirm_strength") or "click"))
    except ValueError:
        strength = ConfirmStrength.CLICK
    return RiskPolicy(
        outcome=str(data.get("outcome") or "pass"),
        confirm_strength=strength,
        step_up_required=bool(data.get("step_up_required", False)),
        # Older explicit administrator overrides used OTP for any step-up.
        # Keep them fail-closed unless the administrator explicitly opts into
        # generic identity reauthentication in the new policy format.
        mfa_required=data.get("mfa_required", bool(data.get("step_up_required", False)) or strength == ConfirmStrength.STEP_UP),
        cooldown_seconds=max(0, int(data.get("cooldown_seconds") or 0)),
        stages=tuple(stages),
        degrade=str(data.get("degrade") or "full"),
        break_glass=bool(data.get("break_glass", True)),
        grantable=bool(data.get("grantable", True)),
        allow_self_approval=bool(data.get("allow_self_approval", False)),
        transfer=str(data.get("transfer") or "readonly_ok"),
        remind_after_hours=_optional_int(data.get("remind_after_hours")),
        escalate_after_hours=_optional_int(data.get("escalate_after_hours")),
        escalate_to=_parse_sources(data.get("escalate_to")),
    )


def _optional_int(value: object) -> int | None:
    """解析可选整数。"""
    if value is None:
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _parse_sources(value: object) -> tuple[ReviewerSourceRef, ...]:
    """解析来源数组。"""
    if not isinstance(value, list):
        return ()
    result: list[ReviewerSourceRef] = []
    for item in value:
        try:
            result.append(ReviewerSourceRef.parse(item))
        except ValueError:
            continue
    return tuple(result)


def preset_diff(preset: str) -> list[dict[str, object]]:
    """对比指定预设与当前预设的策略差异。"""
    from src.apps.core.modules.registry import default_module_registry

    current = get_preset()
    rows: list[dict[str, object]] = []
    for manifest in default_module_registry.manifests:
        for kind in manifest.guard_kinds:
            for risk in Risk:
                if risk == Risk.NONE:
                    continue
                before = preset_policy(risk, current)
                after = preset_policy(risk, preset)
                if policy_to_dict(before) == policy_to_dict(after):
                    continue
                rows.append(
                    {
                        "kind_id": kind.id,
                        "risk": int(risk),
                        "before": before.outcome,
                        "after": after.outcome,
                    }
                )
    return rows
