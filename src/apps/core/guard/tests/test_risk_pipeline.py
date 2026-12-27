"""风险评估管线的异常、预算与智能体加成测试。"""
from __future__ import annotations

import asyncio

import pytest

from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardKindSpec,
    PreviewBundle,
    Risk,
    RiskAssessorSpec,
    RiskFinding,
    Summary,
)
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services import risk as risk_module
from src.apps.core.guard.services.risk import (
    _ASSESSOR_TIMEOUT,
    _invoke_assessor_with_budget,
    assess_risk,
    assess_risk_async,
)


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


def _kind(*, assessors=(), bump: bool = False) -> GuardKindSpec:
    """构造测试类型。"""
    return GuardKindSpec(
        id="demo.risk",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.MEDIUM,
        scope_kind="system",
        assessors=tuple(assessors),
        grant_match_fields=(),
        handlers=_Handlers,
        agent_risk_bump=bump,
    )


def _actor() -> GuardActor:
    """人工发起者。"""
    return GuardActor(kind=ActorKind.USER, user_id=1)


def test_invoke_rejects_non_positive_timeout() -> None:
    """预算非正时直接返回超时哨兵。"""
    assert (
        _invoke_assessor_with_budget(lambda kind, payload: None, _kind(), {}, 0)
        is _ASSESSOR_TIMEOUT
    )


def test_sync_assessor_exception_is_isolated() -> None:
    """同步评估器抛错只跳过自身。"""
    kind = _kind(assessors=("boom",))
    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(
                id="boom",
                owner="guard",
                assessor=lambda kind, payload: (_ for _ in ()).throw(RuntimeError("x")),
            ),
        ),
    )
    risk, findings = assess_risk(kind, {}, _actor(), registry)
    assert risk is Risk.MEDIUM
    assert findings == ()


def test_exhausted_sync_budget_skips_remaining(monkeypatch) -> None:
    """总预算耗尽后不再执行后续评估器。"""
    monkeypatch.setattr(risk_module, "SYNC_ASSESSOR_BUDGET_SECONDS", 0)
    calls: list[str] = []
    kind = _kind(assessors=("one",))
    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(
                id="one",
                owner="guard",
                assessor=lambda kind, payload: calls.append("one"),
            ),
        ),
    )

    assert assess_risk(kind, {}, _actor(), registry) == (Risk.MEDIUM, ())
    assert calls == []


def test_declared_and_finding_risk_take_floor(monkeypatch) -> None:
    """声明风险与评估发现都只能抬高最终风险。"""
    monkeypatch.setattr(risk_module, "get_agent_risk_bump_override", lambda: None)
    kind = _kind(assessors=("finding",))
    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(
                id="finding",
                owner="guard",
                assessor=lambda kind, payload: RiskFinding(
                    assessor_id="finding", risk=Risk.HIGH, explanation="high"
                ),
            ),
        ),
    )

    risk, findings = assess_risk(
        kind, {}, _actor(), registry, declared_risk=Risk.CRITICAL
    )

    assert risk is Risk.CRITICAL
    assert len(findings) == 1


def test_agent_risk_bump(monkeypatch) -> None:
    """智能体与 MCP 发起者在未达 CRITICAL 时抬升一级。"""
    monkeypatch.setattr(risk_module, "get_agent_risk_bump_override", lambda: True)
    kind = _kind(bump=True)

    risk, _ = assess_risk(
        kind, {}, GuardActor(kind=ActorKind.AGENT, user_id=1), build_registry([kind])
    )

    assert risk is Risk.HIGH


def test_async_without_specs_returns_none() -> None:
    """没有异步评估器时返回 NONE。"""
    assert assess_risk_async(_kind(), {}, _actor(), build_registry([_kind()])) == (
        Risk.NONE,
        (),
    )


def test_async_supports_sync_and_coroutine_assessors() -> None:
    """异步模式同时接受普通函数与协程。"""
    kind = _kind(assessors=("plain", "coro"))

    async def _coro(kind, payload):
        """协程评估器：返回 HIGH 风险发现。"""
        return RiskFinding(assessor_id="coro", risk=Risk.HIGH, explanation="high")

    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(
                id="plain",
                owner="guard",
                assessor=lambda kind, payload: RiskFinding(
                    assessor_id="plain", risk=Risk.MEDIUM, explanation="medium"
                ),
                mode="async",
            ),
            RiskAssessorSpec(
                id="coro", owner="guard", assessor=_coro, mode="async"
            ),
        ),
    )

    risk, findings = assess_risk_async(kind, {}, _actor(), registry)

    assert risk is Risk.HIGH
    assert {item.assessor_id for item in findings} == {"plain", "coro"}


def test_async_assessor_failure_and_timeout(monkeypatch) -> None:
    """异步评估器异常或超时都不贡献风险。"""
    kind = _kind(assessors=("boom", "slow"))

    async def _boom(kind, payload):
        """协程评估器：直接抛出异常。"""
        raise RuntimeError("boom")

    async def _slow(kind, payload):
        """协程评估器：休眠超过超时窗口后返回 CRITICAL 发现。"""
        await asyncio.sleep(0.3)
        return RiskFinding(assessor_id="slow", risk=Risk.CRITICAL, explanation="slow")

    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(
                id="boom",
                owner="guard",
                assessor=_boom,
                mode="async",
                timeout_seconds=0.05,
            ),
            RiskAssessorSpec(
                id="slow",
                owner="guard",
                assessor=_slow,
                mode="async",
                timeout_seconds=0.05,
            ),
        ),
    )

    risk, findings = assess_risk_async(kind, {}, _actor(), registry)

    assert risk is Risk.NONE
    assert findings == ()


def test_sync_finding_sets_risk() -> None:
    """同步评估发现抬高最终风险。"""
    kind = _kind(assessors=("finding",))
    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(
                id="finding",
                owner="guard",
                assessor=lambda kind, payload: RiskFinding(
                    assessor_id="finding", risk=Risk.HIGH, explanation="high"
                ),
            ),
        ),
    )

    risk, findings = assess_risk(kind, {}, _actor(), registry)

    assert risk is Risk.HIGH
    assert findings[0].assessor_id == "finding"
