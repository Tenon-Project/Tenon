"""Guard 注册表构建与运行期注册校验测试。"""
from __future__ import annotations

from dataclasses import replace

import pytest

from src.apps.core.guard.contracts import (
    GuardKindSpec,
    PreviewBundle,
    ReviewerSourceSpec,
    Risk,
    RiskAssessorSpec,
    RiskFinding,
    ScopeProviderSpec,
    Summary,
)
from src.apps.core.guard.registry import (
    GuardBackendRegistration,
    GuardRegistry,
    GuardRegistryError,
    build_registry,
    default_guard_registry,
    reset_default_guard_registry,
    risk_from_findings,
)


class _Handlers:
    """完整处理器。"""

    def summary(self, payload):
        """返回确认摘要文本。"""
        return "demo"

    def preview(self, payload, risk):
        """返回预览信息块。"""
        return PreviewBundle(blocks=(Summary(text="demo"),))

    def execute(self, context):
        """执行确认操作（测试中为空实现）。"""
        return None


def _kind(**overrides: object) -> GuardKindSpec:
    """构造测试类型。"""
    base = GuardKindSpec(
        id="demo.registry",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.LOW,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_Handlers,
    )
    return replace(base, **overrides)


def test_build_registry_rejects_invalid_kinds() -> None:
    """类型 id、重复与处理器缺失都拒绝。"""
    with pytest.raises(GuardRegistryError):
        build_registry([_kind(id=" ")])
    with pytest.raises(GuardRegistryError):
        build_registry([_kind(), _kind()])
    with pytest.raises(GuardRegistryError):
        build_registry([_kind(handlers=None)])
    with pytest.raises(GuardRegistryError):
        build_registry([_kind(handlers=object)])

    class _NoSummary:
        """缺少 summary 的处理器桩。"""

        execute = _Handlers.execute

    with pytest.raises(GuardRegistryError):
        build_registry([_kind(handlers=_NoSummary)])

    class _BadSummary:
        """summary 非可调用对象的处理器桩。"""

        summary = 1
        execute = _Handlers.execute

    with pytest.raises(GuardRegistryError):
        build_registry([_kind(handlers=_BadSummary)])


def test_build_registry_validates_execution_modes_and_hooks() -> None:
    """执行模式与修订/撤销钩子必须完整。"""
    with pytest.raises(GuardRegistryError):
        build_registry([_kind(interactive_capable=False, async_capable=False)])

    class _NoExecute:
        """缺少 execute 的处理器桩。"""

        summary = _Handlers.summary

    with pytest.raises(GuardRegistryError):
        build_registry([_kind(handlers=_NoExecute, async_capable=True)])

    with pytest.raises(GuardRegistryError):
        build_registry([_kind(revisable=True)])
    with pytest.raises(GuardRegistryError):
        build_registry([_kind(undoable=True)])


def test_build_registry_validates_scope_providers() -> None:
    """范围提供者 id、重复与解析器可调用性校验。"""
    with pytest.raises(GuardRegistryError):
        build_registry([], scope_providers=[ScopeProviderSpec(kind=" ", owner="guard")])
    provider = ScopeProviderSpec(kind="group", owner="guard", reviewers=lambda scope: ())
    with pytest.raises(GuardRegistryError):
        build_registry([], scope_providers=[provider, provider])
    with pytest.raises(GuardRegistryError):
        build_registry(
            [], scope_providers=[ScopeProviderSpec(kind="group", owner="guard", reviewers=object())]
        )
    with pytest.raises(GuardRegistryError):
        build_registry(
            [], scope_providers=[ScopeProviderSpec(kind="group", owner="guard", viewers=object())]
        )


def test_build_registry_validates_reviewer_sources_and_assessors() -> None:
    """审批人来源与评估器的重复、可调用性校验。"""
    with pytest.raises(GuardRegistryError):
        build_registry([], reviewer_sources=[ReviewerSourceSpec(id=" ", owner="guard", label_key="x")])
    source = ReviewerSourceSpec(id="team", owner="guard", label_key="x", resolver=lambda scope, context: ())
    with pytest.raises(GuardRegistryError):
        build_registry([], reviewer_sources=[source, source])
    with pytest.raises(GuardRegistryError):
        build_registry(
            [],
            reviewer_sources=[ReviewerSourceSpec(id="team", owner="guard", label_key="x", resolver=object())],
        )

    with pytest.raises(GuardRegistryError):
        build_registry([], risk_assessors=[RiskAssessorSpec(id=" ", owner="guard")])
    assessor = RiskAssessorSpec(id="scan", owner="guard", assessor=lambda k, p: None)
    with pytest.raises(GuardRegistryError):
        build_registry([], risk_assessors=[assessor, assessor])
    with pytest.raises(GuardRegistryError):
        build_registry(
            [],
            risk_assessors=[RiskAssessorSpec(id="scan", owner="guard", assessor=object())],
        )


def test_build_registry_validates_backends() -> None:
    """审批后端 id 与重复校验。"""
    with pytest.raises(GuardRegistryError):
        build_registry([], backends=[GuardBackendRegistration(backend_id=" ", owner="guard")])
    backend = GuardBackendRegistration(backend_id="external", owner="guard")
    with pytest.raises(GuardRegistryError):
        build_registry([], backends=[backend, backend])


def test_runtime_registration_rejects_bad_resolvers() -> None:
    """运行期注册同样拒绝不可调用的解析器与重复 id。"""
    registry = build_registry([_kind()])

    with pytest.raises(GuardRegistryError):
        registry.register_scope_provider(
            ScopeProviderSpec(kind="group", owner="guard", reviewers=object())
        )
    with pytest.raises(GuardRegistryError):
        registry.register_scope_provider(
            ScopeProviderSpec(kind="group", owner="guard", viewers=object())
        )
    registry.register_scope_provider(ScopeProviderSpec(kind="group", owner="guard"))
    with pytest.raises(GuardRegistryError):
        registry.register_scope_provider(ScopeProviderSpec(kind="group", owner="guard"))

    with pytest.raises(GuardRegistryError):
        registry.register_reviewer_source(
            ReviewerSourceSpec(id="team", owner="guard", label_key="x", resolver=object())
        )
    registry.register_reviewer_source(ReviewerSourceSpec(id="team", owner="guard", label_key="x"))
    with pytest.raises(GuardRegistryError):
        registry.register_reviewer_source(ReviewerSourceSpec(id="team", owner="guard", label_key="x"))

    with pytest.raises(GuardRegistryError):
        registry.register_risk_assessor(
            RiskAssessorSpec(id="scan", owner="guard", assessor=object())
        )
    registry.register_risk_assessor(RiskAssessorSpec(id="scan", owner="guard"))
    with pytest.raises(GuardRegistryError):
        registry.register_risk_assessor(RiskAssessorSpec(id="scan", owner="guard"))


def test_viewers_for_scope_rejects_non_callable() -> None:
    """直接构造的注册表在解析只读用户时仍做可调用性保护。"""
    registry = GuardRegistry(
        kinds={},
        scope_providers={
            "group": ScopeProviderSpec(kind="group", owner="guard", viewers=object())
        },
        reviewer_sources={},
        risk_assessors={},
        backends={},
    )

    with pytest.raises(GuardRegistryError):
        registry.viewers_for_scope(ScopeRefGroup())


class ScopeRefGroup:
    """测试范围对象。"""

    kind = "group"
    id = "1"


def test_missing_assessor_is_ignored() -> None:
    """类型引用了未注册评估器时返回空集合。"""
    registry = build_registry([_kind(assessors=("missing",))])

    assert registry.assessors_for(_kind(assessors=("missing",))) == ()
    assert registry.async_assessors_for(_kind(assessors=("missing",))) == ()


def test_risk_from_findings_returns_highest() -> None:
    """评估结果取最高风险，空集合为 NONE。"""
    assert risk_from_findings(()) is Risk.NONE
    findings = (
        RiskFinding(assessor_id="a", risk=Risk.LOW, explanation="low"),
        RiskFinding(assessor_id="b", risk=Risk.CRITICAL, explanation="high"),
    )
    assert risk_from_findings(findings) is Risk.CRITICAL


def test_reset_default_registry_clears_cache() -> None:
    """重置后重新构建默认注册表。"""
    first = default_guard_registry()
    reset_default_guard_registry()
    second = default_guard_registry()

    assert first is not second
