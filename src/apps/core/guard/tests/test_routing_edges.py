"""路由降级、个人预设与阶段解析边界测试。"""
from __future__ import annotations

import pytest

from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardKindSpec,
    GuardUnresolvable,
    Mode,
    Outcome,
    PreviewBundle,
    Risk,
    RiskPolicy,
    StagePolicy,
    Summary,
)
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services.routing import _mode_for_actor, _resolve_stages, route


class _Handlers:
    """占位处理器。"""

    def summary(self, payload):
        """返回摘要占位文本。"""
        return "demo"

    def preview(self, payload, risk):
        """返回预览占位块。"""
        return PreviewBundle(blocks=(Summary(text="demo"),))

    def execute(self, context):
        """占位执行器，不做任何事。"""
        return None


def _kind() -> GuardKindSpec:
    """构造测试类型。"""
    return GuardKindSpec(
        id="demo.route",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_Handlers,
    )


def _actor(kind: ActorKind = ActorKind.USER) -> GuardActor:
    """构造发起者。"""
    return GuardActor(kind=kind, user_id=1 if kind == ActorKind.USER else None)


def test_personal_preset_degrades_approval_to_confirm() -> None:
    """个人预设把团队审批降级为确认。"""
    decision = route(
        kind=_kind(),
        risk=Risk.HIGH,
        scope=None,
        actor=_actor(),
        policy=RiskPolicy(outcome="approval"),
        registry=build_registry([_kind()]),
        preset="personal",
    )

    assert decision.outcome is Outcome.CONFIRM
    assert decision.degraded_from is Outcome.APPROVAL
    assert decision.reason == "personal_preset_uses_confirm"


def test_unresolvable_stage_degrades_to_confirm() -> None:
    """审批人无法解析且策略允许降级时转确认。"""
    decision = route(
        kind=_kind(),
        risk=Risk.HIGH,
        scope=None,
        actor=_actor(),
        policy=RiskPolicy(
            outcome="approval",
            stages=(StagePolicy(sources=(), required=1),),
            degrade="to_confirm",
        ),
        registry=build_registry([_kind()]),
        preset="small_team",
    )

    assert decision.outcome is Outcome.CONFIRM
    assert decision.degraded_from is Outcome.APPROVAL
    assert decision.reason.startswith("unresolvable:")


def test_unresolvable_without_degrade_raises() -> None:
    """策略禁止降级时审批人缺失必须失败。"""
    with pytest.raises(GuardUnresolvable):
        route(
            kind=_kind(),
            risk=Risk.HIGH,
            scope=None,
            actor=_actor(),
            policy=RiskPolicy(
                outcome="approval",
                stages=(StagePolicy(sources=(), required=1),),
                degrade="none",
            ),
            registry=build_registry([_kind()]),
            preset="small_team",
        )


def test_resolve_stages_without_strategy_stages() -> None:
    """策略未配置阶段时返回不可解析原因。"""
    stages, resolvable, reason = _resolve_stages(
        kind=_kind(),
        scope=None,
        policy=RiskPolicy(outcome="approval", stages=()),
        actor=_actor(),
        registry=build_registry([_kind()]),
    )

    assert stages == ()
    assert resolvable is False
    assert reason == "strategy_has_no_stages"


def test_resolve_stages_reports_insufficient_candidates() -> None:
    """候选人不足时返回阶段级原因。"""
    stages, resolvable, reason = _resolve_stages(
        kind=_kind(),
        scope=None,
        policy=RiskPolicy(
            outcome="approval",
            stages=(StagePolicy(sources=(), required=1),),
        ),
        actor=_actor(),
        registry=build_registry([_kind()]),
    )

    assert len(stages) == 1
    assert resolvable is False
    assert reason == "stage_0_insufficient"


def test_confirm_mode_for_automation_is_async() -> None:
    """自动化确认走异步模式。"""
    assert (
        _mode_for_actor(_actor(ActorKind.AUTOMATION), is_confirm=True) is Mode.ASYNC
    )
    assert (
        _mode_for_actor(_actor(ActorKind.AUTOMATION), is_confirm=False) is Mode.ASYNC
    )
    assert _mode_for_actor(_actor(), is_confirm=True) is Mode.INTERACTIVE
