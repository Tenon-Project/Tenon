"""Guard 注册表与声明校验。

注册表在首次使用时从各模块 manifest 聚合并冻结；重复的类型、来源或评估器
会在构建阶段直接失败，避免运行期出现"某个 kind 没有 handler"的半成品。
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field

from src.apps.core.guard.contracts import (
    GuardKindSpec,
    ReviewerSourceSpec,
    Risk,
    RiskAssessorSpec,
    RiskFinding,
    ScopeProviderSpec,
    ScopeRef,
)


class GuardRegistryError(ValueError):
    """Guard 注册表声明非法。"""


@dataclass(frozen=True)
class GuardBackendRegistration:
    """可替换的团队审批后端登记。"""

    backend_id: str
    owner: str
    factory: object | None = None


@dataclass
class GuardRegistry:
    """冻结后的 Guard 类型与扩展点索引。"""

    kinds: dict[str, GuardKindSpec]
    scope_providers: dict[str, ScopeProviderSpec] = field(default_factory=dict)
    reviewer_sources: dict[str, ReviewerSourceSpec] = field(default_factory=dict)
    risk_assessors: dict[str, RiskAssessorSpec] = field(default_factory=dict)
    backends: dict[str, GuardBackendRegistration] = field(default_factory=dict)

    def get_kind(self, kind_id: str) -> GuardKindSpec:
        """按全名查找受控操作类型；可撤销类型按 ``<kind>.undo`` 显式派生。"""
        normalized = str(kind_id or "").strip()
        kind = self.kinds.get(normalized)
        if kind is None and normalized.endswith(".undo"):
            base = self.kinds.get(normalized[: -len(".undo")])
            if base is not None and base.undoable:
                from src.apps.core.guard.services.undo import build_derived_undo_kind

                return build_derived_undo_kind(base, self.handlers_for(base))
        if kind is None:
            raise GuardRegistryError(f"未声明的受控操作类型: {normalized}")
        return kind

    def handlers_for(self, kind: GuardKindSpec) -> object:
        """返回类型绑定的处理函数实例。"""
        handlers = kind.handlers
        if handlers is None:
            raise GuardRegistryError(f"受控操作类型 {kind.id} 未绑定 handlers")
        if isinstance(handlers, type):
            instance = handlers()
            return instance
        return handlers

    def reviewers_for_scope(self, scope: ScopeRef | None) -> frozenset[int]:
        """解析资源范围内可审批的用户。"""
        if scope is None:
            return frozenset()
        provider = self.scope_providers.get(scope.kind)
        if provider is None or provider.reviewers is None:
            return frozenset()
        resolver = provider.reviewers
        if not callable(resolver):
            raise GuardRegistryError(f"范围 {scope.kind} 的 reviewers 不可调用")
        return frozenset(int(item) for item in resolver(scope))

    def viewers_for_scope(self, scope: ScopeRef | None) -> frozenset[int]:
        """解析资源范围内只读可见的用户。"""
        if scope is None:
            return frozenset()
        provider = self.scope_providers.get(scope.kind)
        if provider is None or provider.viewers is None:
            return frozenset()
        resolver = provider.viewers
        if not callable(resolver):
            raise GuardRegistryError(f"范围 {scope.kind} 的 viewers 不可调用")
        return frozenset(int(item) for item in resolver(scope))

    def resolve_reviewer_source(
        self,
        source_id: str,
        scope: ScopeRef | None,
        context: Mapping[str, object] | None = None,
    ) -> frozenset[int]:
        """调用插件或宿主声明的动态审批人来源。"""
        spec = self.reviewer_sources.get(str(source_id or "").strip())
        if spec is None:
            raise GuardRegistryError(f"未声明的审批人来源: {source_id}")
        resolver = spec.resolver
        if not callable(resolver):
            raise GuardRegistryError(f"审批人来源 {source_id} 未实现 resolver")
        return frozenset(int(item) for item in resolver(scope, dict(context or {})))

    def assessors_for(self, kind: GuardKindSpec) -> tuple[RiskAssessorSpec, ...]:
        """返回适用于该类型的同步风险评估器。"""
        return tuple(
            spec
            for spec in self._assessors_for_kind(kind)
            if spec.mode == "sync"
        )

    def async_assessors_for(self, kind: GuardKindSpec) -> tuple[RiskAssessorSpec, ...]:
        """返回适用于该类型的异步风险评估器。"""
        return tuple(
            spec
            for spec in self._assessors_for_kind(kind)
            if spec.mode == "async"
        )

    def _assessors_for_kind(self, kind: GuardKindSpec) -> tuple[RiskAssessorSpec, ...]:
        """返回所有适用于该类型的评估器（同步 + 异步）。"""
        result: list[RiskAssessorSpec] = []
        for assessor_id in kind.assessors:
            spec = self.risk_assessors.get(assessor_id)
            if spec is None:
                continue
            if spec.applies_to == "own" and spec.owner != kind.owner:
                continue
            result.append(spec)
        return tuple(result)

    def register_kind(self, kind: GuardKindSpec) -> None:
        """在运行期注册一个受控操作类型（插件加载路径使用）。"""
        if not kind.id.strip():
            raise GuardRegistryError("受控操作类型 id 不能为空")
        if kind.id in self.kinds:
            raise GuardRegistryError(f"受控操作类型重复: {kind.id}")
        _validate_handlers(kind)
        self.kinds[kind.id] = kind

    def register_scope_provider(self, provider: ScopeProviderSpec) -> None:
        """在运行期注册资源范围提供者。"""
        if not provider.kind.strip():
            raise GuardRegistryError("资源范围 kind 不能为空")
        if provider.kind in self.scope_providers:
            raise GuardRegistryError(f"资源范围提供者重复: {provider.kind}")
        if provider.reviewers is not None and _callable_or_none(provider.reviewers) is None:
            raise GuardRegistryError(f"资源范围 {provider.kind} 的 reviewers 不可调用")
        if provider.viewers is not None and _callable_or_none(provider.viewers) is None:
            raise GuardRegistryError(f"资源范围 {provider.kind} 的 viewers 不可调用")
        self.scope_providers[provider.kind] = provider

    def register_reviewer_source(self, source: ReviewerSourceSpec) -> None:
        """在运行期注册审批人来源。"""
        if not source.id.strip():
            raise GuardRegistryError("审批人来源 id 不能为空")
        if source.id in self.reviewer_sources:
            raise GuardRegistryError(f"审批人来源重复: {source.id}")
        if source.resolver is not None and _callable_or_none(source.resolver) is None:
            raise GuardRegistryError(f"审批人来源 {source.id} 的 resolver 不可调用")
        self.reviewer_sources[source.id] = source

    def register_risk_assessor(self, assessor: RiskAssessorSpec) -> None:
        """在运行期注册风险评估器。"""
        if not assessor.id.strip():
            raise GuardRegistryError("风险评估器 id 不能为空")
        if assessor.id in self.risk_assessors:
            raise GuardRegistryError(f"风险评估器重复: {assessor.id}")
        if assessor.assessor is not None and _callable_or_none(assessor.assessor) is None:
            raise GuardRegistryError(f"风险评估器 {assessor.id} 不可调用")
        self.risk_assessors[assessor.id] = assessor

    def register_backend(self, backend: GuardBackendRegistration) -> None:
        """在运行期注册团队审批后端。"""
        if not backend.backend_id.strip():
            raise GuardRegistryError("审批后端 id 不能为空")
        if backend.backend_id in self.backends:
            raise GuardRegistryError(f"审批后端重复: {backend.backend_id}")
        self.backends[backend.backend_id] = backend

    def unregister_owner(self, owner: str) -> int:
        """移除某个 owner 注册的全部类型与扩展点，返回移除数量。"""
        normalized = str(owner or "").strip()
        if not normalized:
            return 0
        removed = 0
        for kind_id, kind in tuple(self.kinds.items()):
            if kind.owner == normalized:
                del self.kinds[kind_id]
                removed += 1
        for scope_kind, provider in tuple(self.scope_providers.items()):
            if provider.owner == normalized:
                del self.scope_providers[scope_kind]
                removed += 1
        for source_id, source in tuple(self.reviewer_sources.items()):
            if source.owner == normalized:
                del self.reviewer_sources[source_id]
                removed += 1
        for assessor_id, assessor in tuple(self.risk_assessors.items()):
            if assessor.owner == normalized:
                del self.risk_assessors[assessor_id]
                removed += 1
        for backend_id, backend in tuple(self.backends.items()):
            if backend.owner == normalized:
                del self.backends[backend_id]
                removed += 1
        return removed


def _callable_or_none(value: object) -> Callable[..., object] | None:
    """把声明值转为可调用对象；非可调用值返回 None。"""
    if callable(value):
        return value
    return None


def build_registry(
    kinds: Iterable[GuardKindSpec],
    scope_providers: Iterable[ScopeProviderSpec] = (),
    reviewer_sources: Iterable[ReviewerSourceSpec] = (),
    risk_assessors: Iterable[RiskAssessorSpec] = (),
    backends: Iterable[GuardBackendRegistration] = (),
) -> GuardRegistry:
    """构建并校验注册表。"""
    kind_index: dict[str, GuardKindSpec] = {}
    for kind in kinds:
        if not kind.id.strip():
            raise GuardRegistryError("受控操作类型 id 不能为空")
        if kind.id in kind_index:
            raise GuardRegistryError(f"受控操作类型重复: {kind.id}")
        _validate_handlers(kind)
        kind_index[kind.id] = kind

    scope_index: dict[str, ScopeProviderSpec] = {}
    for provider in scope_providers:
        if not provider.kind.strip():
            raise GuardRegistryError("资源范围 kind 不能为空")
        if provider.kind in scope_index:
            raise GuardRegistryError(f"资源范围提供者重复: {provider.kind}")
        if provider.reviewers is not None and _callable_or_none(provider.reviewers) is None:
            raise GuardRegistryError(f"资源范围 {provider.kind} 的 reviewers 不可调用")
        if provider.viewers is not None and _callable_or_none(provider.viewers) is None:
            raise GuardRegistryError(f"资源范围 {provider.kind} 的 viewers 不可调用")
        scope_index[provider.kind] = provider

    source_index: dict[str, ReviewerSourceSpec] = {}
    for source in reviewer_sources:
        if not source.id.strip():
            raise GuardRegistryError("审批人来源 id 不能为空")
        if source.id in source_index:
            raise GuardRegistryError(f"审批人来源重复: {source.id}")
        if source.resolver is not None and _callable_or_none(source.resolver) is None:
            raise GuardRegistryError(f"审批人来源 {source.id} 的 resolver 不可调用")
        source_index[source.id] = source

    assessor_index: dict[str, RiskAssessorSpec] = {}
    for assessor in risk_assessors:
        if not assessor.id.strip():
            raise GuardRegistryError("风险评估器 id 不能为空")
        if assessor.id in assessor_index:
            raise GuardRegistryError(f"风险评估器重复: {assessor.id}")
        if assessor.assessor is not None and _callable_or_none(assessor.assessor) is None:
            raise GuardRegistryError(f"风险评估器 {assessor.id} 不可调用")
        assessor_index[assessor.id] = assessor

    backend_index: dict[str, GuardBackendRegistration] = {}
    for backend in backends:
        if not backend.backend_id.strip():
            raise GuardRegistryError("审批后端 id 不能为空")
        if backend.backend_id in backend_index:
            raise GuardRegistryError(f"审批后端重复: {backend.backend_id}")
        backend_index[backend.backend_id] = backend

    return GuardRegistry(
        kinds=kind_index,
        scope_providers=scope_index,
        reviewer_sources=source_index,
        risk_assessors=assessor_index,
        backends=backend_index,
    )


def _validate_handlers(kind: GuardKindSpec) -> None:
    """校验类型的必需处理函数。"""
    handlers = kind.handlers
    if handlers is None:
        raise GuardRegistryError(f"受控操作类型 {kind.id} 未绑定 handlers")
    target = handlers() if isinstance(handlers, type) else handlers
    try:
        summary = target.summary
    except AttributeError as exc:
        raise GuardRegistryError(f"受控操作类型 {kind.id} 缺少 summary()") from exc
    if not callable(summary):
        raise GuardRegistryError(f"受控操作类型 {kind.id} 的 summary 不可调用")
    if not kind.interactive_capable and not kind.async_capable:
        raise GuardRegistryError(f"受控操作类型 {kind.id} 至少需要一种执行模式")
    if kind.async_capable:
        try:
            execute = target.execute
        except AttributeError as exc:
            raise GuardRegistryError(f"受控操作类型 {kind.id} 缺少 execute()") from exc
        if not callable(execute):
            raise GuardRegistryError(f"受控操作类型 {kind.id} 的 execute 不可调用")
    if kind.revisable:
        try:
            revise = target.revise
        except AttributeError as exc:
            raise GuardRegistryError(f"受控操作类型 {kind.id} 缺少 revise()") from exc
        if not callable(revise):
            raise GuardRegistryError(f"受控操作类型 {kind.id} 的 revise 不可调用")
    if kind.undoable:
        try:
            undo = target.undo
        except AttributeError as exc:
            raise GuardRegistryError(f"受控操作类型 {kind.id} 缺少 undo()") from exc
        if not callable(undo):
            raise GuardRegistryError(f"受控操作类型 {kind.id} 的 undo 不可调用")


_default_registry: GuardRegistry | None = None


def default_guard_registry() -> GuardRegistry:
    """返回进程级 Guard 注册表。

    延迟导入模块注册表，避免 ``guard`` manifest 与核心 loader 形成导入环。
    """
    global _default_registry
    if _default_registry is not None:
        return _default_registry
    from src.apps.core.modules.registry import default_module_registry

    manifests = default_module_registry.manifests
    kinds = [kind for manifest in manifests for kind in manifest.guard_kinds]
    scopes = [item for manifest in manifests for item in manifest.guard_scope_providers]
    sources = [item for manifest in manifests for item in manifest.guard_reviewer_sources]
    assessors = [item for manifest in manifests for item in manifest.guard_risk_assessors]
    backends = [item for manifest in manifests for item in manifest.guard_backends]
    _default_registry = build_registry(
        kinds=kinds,
        scope_providers=scopes,
        reviewer_sources=sources,
        risk_assessors=assessors,
        backends=backends,
    )
    return _default_registry


def reset_default_guard_registry() -> None:
    """清空进程级注册表缓存，供测试与插件热加载使用。"""
    global _default_registry
    _default_registry = None


def risk_from_findings(findings: Iterable[RiskFinding]) -> Risk:
    """取一组评估结果中的最高风险。"""
    highest = Risk.NONE
    for finding in findings:
        if finding.risk > highest:
            highest = finding.risk
    return highest
