"""Guard 注册表运行期注册、扩展点解析与注销测试。"""
from __future__ import annotations

from dataclasses import dataclass

import pytest

from src.apps.core.guard.contracts import (
    GuardKindSpec,
    Risk,
    RiskAssessorSpec,
    ReviewerSourceRef,
    ReviewerSourceSpec,
    ScopeProviderSpec,
    ScopeRef,
)
from src.apps.core.guard.registry import (
    GuardBackendRegistration,
    GuardRegistry,
    GuardRegistryError,
    build_registry,
)


@dataclass(frozen=True)
class _Payload:
    """测试 payload。"""

    name: str


class _Handlers:
    """满足全部可选处理函数的最小实现。"""

    def summary(self, payload):
        """返回演示摘要。"""
        return "demo"

    def execute(self, context):
        """空执行实现。"""
        return None

    def revise(self, old_payload, new_payload):
        """空修订实现。"""
        return None

    def undo(self, ctx):
        """空撤销实现。"""
        return None


def _kind(kind_id: str = "demo.kind", owner: str = "guard") -> GuardKindSpec:
    """构造演示用 GuardKindSpec。"""
    return GuardKindSpec(
        id=kind_id,
        owner=owner,
        label_key="guard.kinds.demo",
        payload_schema=_Payload,
        base_risk=Risk.MEDIUM,
        scope_kind="system",
        assessors=("sync", "async", "foreign"),
        grant_match_fields=(),
        revisable=True,
        undoable=True,
        handlers=_Handlers,
    )


def test_handlers_for_instantiates_classes_and_rejects_missing() -> None:
    """类处理器按需实例化；空处理器与实例处理器行为明确。"""
    registry = build_registry([_kind()])
    handlers = registry.handlers_for(registry.get_kind("demo.kind"))
    assert isinstance(handlers, _Handlers)

    instance = _Handlers()
    kind = GuardKindSpec(
        id="demo.instance",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=_Payload,
        base_risk=Risk.MEDIUM,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=instance,
    )
    registry.register_kind(kind)
    assert registry.handlers_for(kind) is instance

    broken = GuardKindSpec(
        id="demo.broken",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=_Payload,
        base_risk=Risk.MEDIUM,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=None,
    )
    registry.kinds["demo.broken"] = broken
    with pytest.raises(GuardRegistryError):
        registry.handlers_for(broken)


def test_scope_providers_resolve_reviewers_and_viewers() -> None:
    """范围提供者解析 reviewers/viewers，并拒绝不可调用声明。"""
    registry = GuardRegistry(kinds={})
    provider = ScopeProviderSpec(
        kind="site",
        owner="demo",
        reviewers=lambda scope: {1, 2},
        viewers=lambda scope: {2, 3},
    )
    registry.register_scope_provider(provider)
    scope = ScopeRef(kind="site", id="s1")
    assert registry.reviewers_for_scope(scope) == frozenset({1, 2})
    assert registry.viewers_for_scope(scope) == frozenset({2, 3})
    assert registry.reviewers_for_scope(None) == frozenset()
    assert registry.viewers_for_scope(None) == frozenset()
    assert registry.reviewers_for_scope(ScopeRef(kind="unknown", id="x")) == frozenset()

    registry.scope_providers["bad"] = ScopeProviderSpec(
        kind="bad",
        owner="demo",
        reviewers="not-callable",
    )
    with pytest.raises(GuardRegistryError):
        registry.reviewers_for_scope(ScopeRef(kind="bad", id="x"))

    with pytest.raises(GuardRegistryError):
        registry.register_scope_provider(ScopeProviderSpec(kind="site", owner="demo"))


def test_reviewer_sources_resolve_and_validate() -> None:
    """动态审批人来源解析与错误语义。"""
    registry = GuardRegistry(kinds={})
    source = ReviewerSourceSpec(
        id="oncall",
        owner="demo",
        label_key="guard.sources.oncall",
        resolver=lambda scope, context: {7},
    )
    registry.register_reviewer_source(source)
    assert registry.resolve_reviewer_source("oncall", None) == frozenset({7})
    with pytest.raises(GuardRegistryError):
        registry.resolve_reviewer_source("missing", None)

    registry.reviewer_sources["broken"] = ReviewerSourceSpec(
        id="broken",
        owner="demo",
        label_key="guard.sources.broken",
        resolver="nope",
    )
    with pytest.raises(GuardRegistryError):
        registry.resolve_reviewer_source("broken", None)
    with pytest.raises(GuardRegistryError):
        registry.register_reviewer_source(
            ReviewerSourceSpec(id="oncall", owner="demo", label_key="guard.sources.oncall")
        )


def test_register_kind_scope_source_assessor_backend_errors() -> None:
    """运行期注册的空 id、重复与不可调用声明统一报错。"""
    registry = GuardRegistry(kinds={})
    with pytest.raises(GuardRegistryError):
        registry.register_kind(_kind(kind_id=""))
    kg = _kind()
    registry.register_kind(kg)
    with pytest.raises(GuardRegistryError):
        registry.register_kind(_kind())

    with pytest.raises(GuardRegistryError):
        registry.register_scope_provider(ScopeProviderSpec(kind="", owner="demo"))
    with pytest.raises(GuardRegistryError):
        registry.register_reviewer_source(
            ReviewerSourceSpec(id="", owner="demo", label_key="guard.sources.empty")
        )

    with pytest.raises(GuardRegistryError):
        registry.register_risk_assessor(RiskAssessorSpec(id="", owner="demo"))
    with pytest.raises(GuardRegistryError):
        registry.register_risk_assessor(
            RiskAssessorSpec(id="bad", owner="demo", assessor="not-callable")
        )

    with pytest.raises(GuardRegistryError):
        registry.register_backend(GuardBackendRegistration(backend_id="", owner="demo"))
    backend = GuardBackendRegistration(backend_id="feishu", owner="demo")
    registry.register_backend(backend)
    with pytest.raises(GuardRegistryError):
        registry.register_backend(backend)


def test_unregister_owner_removes_all_registrations() -> None:
    """注销插件 owner 时清空类型、范围、来源、评估器与后端。"""
    kind = _kind(owner="plugin-x")
    registry = GuardRegistry(kinds={kind.id: kind})
    registry.register_scope_provider(
        ScopeProviderSpec(kind="site", owner="plugin-x", viewers=lambda scope: {1})
    )
    registry.register_reviewer_source(
        ReviewerSourceSpec(
            id="oncall",
            owner="plugin-x",
            label_key="guard.sources.oncall",
            resolver=lambda scope, ctx: {1},
        )
    )
    registry.register_risk_assessor(
        RiskAssessorSpec(id="ai", owner="plugin-x", assessor=lambda kind, payload: None)
    )
    registry.register_backend(
        GuardBackendRegistration(backend_id="feishu", owner="plugin-x")
    )

    assert registry.unregister_owner("plugin-x") == 5
    assert registry.unregister_owner("") == 0
    assert registry.unregister_owner("plugin-x") == 0
    assert not registry.kinds
    assert not registry.scope_providers
    assert not registry.reviewer_sources
    assert not registry.risk_assessors
    assert not registry.backends


def test_assessor_mode_filters_by_owner() -> None:
    """同步/异步评估器按 mode 分流；非 own 来源可跨 owner。"""
    kind = _kind()
    registry = build_registry(
        [kind],
        risk_assessors=(
            RiskAssessorSpec(id="sync", owner="guard", assessor=lambda k, p: None),
            RiskAssessorSpec(
                id="async",
                owner="guard",
                assessor=lambda k, p: None,
                mode="async",
            ),
            RiskAssessorSpec(
                id="foreign",
                owner="other",
                assessor=lambda k, p: None,
                applies_to="all",
            ),
            RiskAssessorSpec(
                id="foreign-own",
                owner="other",
                assessor=lambda k, p: None,
            ),
        ),
    )
    sync_ids = {spec.id for spec in registry.assessors_for(kind)}
    async_ids = {spec.id for spec in registry.async_assessors_for(kind)}
    assert sync_ids == {"sync", "foreign"}
    assert async_ids == {"async"}


def test_reviewer_source_ref_parse_forms() -> None:
    """审批人来源支持结构化与 ``kind:value`` 文本。"""
    assert ReviewerSourceRef.parse("permission:guard.review") == ReviewerSourceRef(
        "permission", "guard.review"
    )
    assert ReviewerSourceRef.parse({"kind": "role", "value": "admin"}) == ReviewerSourceRef(
        "role", "admin"
    )
    with pytest.raises(ValueError):
        ReviewerSourceRef.parse("")
