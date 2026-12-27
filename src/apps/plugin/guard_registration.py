"""插件 ``guard`` 契约的宿主注册与执行桥。

插件在 ``plugin.yaml`` 声明 kind、范围、审批人来源、评估器与后端，在插件
后端用 :mod:`src.plugin_sdk.guard` 注册处理函数。本模块把这些声明投影为
宿主 Guard 注册表条目，并通过插件沙箱执行 executor 等回调。
"""
from __future__ import annotations

import importlib
import json
from collections.abc import Callable, Iterable, Mapping
from contextlib import ExitStack
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from src.apps.core.guard.approval.backend import (
    BackendHandle,
    BackendOpen,
    BackendStatus,
)
from src.apps.core.guard.contracts import (
    ConfirmStrength,
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    InvalidationVerdict,
    PreviewBundle,
    ReviewerSourceRef,
    ReviewerSourceSpec,
    Risk,
    RiskAssessorSpec,
    RiskFinding,
    RiskPolicy,
    ScopeProviderSpec,
    ScopeRef,
    StagePolicy,
    TerminalContext,
    UndoContext,
    UndoResult,
)
from src.apps.core.guard.preview_schema import (
    parse_plugin_preview,
    sanitize_preview_bundle,
)
from src.apps.core.guard.registry import GuardBackendRegistration, GuardRegistry
from src.apps.plugin.core.invocation import (
    InvocationContextManager,
    create_invocation_context,
)
from src.apps.plugin.core.manifest_v2 import (
    PluginGuardAssessorDeclaration,
    PluginGuardContract,
    PluginGuardKindDeclaration,
    PluginGuardReviewerSourceDeclaration,
    PluginGuardScopeDeclaration,
    normalize_api_v2_guard_contract,
)
from src.apps.plugin.core.sandbox import (
    PluginSandbox,
    enter_plugin_context,
    exit_plugin_context,
    runtime_guard,
    trusted_internal_imports,
)
from src.plugin_sdk import guard as guard_sdk
from src.plugin_sdk.runtime import bind_context, bind_plugin
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.plugin.base import BasePlugin

PLUGIN_GUARD_TIMEOUT_SECONDS = 60
PLUGIN_GUARD_CAPABILITY = "plugin.guard"

_GUARD_EVENT_SUBSCRIBERS: dict[str, list[tuple[str, Callable]]] = {}


@dataclass(frozen=True)
class PluginGuardRuntime:
    """注册与执行插件 Guard 回调所需的宿主上下文。"""

    plugin_id: str
    plugin_dir: str
    permissions: tuple[str, ...]
    sandbox_disabled: bool
    handlers: Mapping[str, Mapping[str, Callable]]
    extensions: Mapping[str, Mapping[str, Callable]]
    plugin: BasePlugin | None = None

    def invoke(self, handler_name: str, func: Callable, *args: object) -> object:
        """在插件沙箱与可信调用上下文中执行回调。"""
        return self.invoke_for_user(handler_name, func, None, *args)

    def invoke_for_user(
        self,
        handler_name: str,
        func: Callable,
        actor_user_id: int | None,
        *args: object,
    ) -> object:
        """以指定最终用户身份执行回调。"""
        invocation = create_invocation_context(
            caller_plugin_id="guard",
            target_plugin_id=self.plugin_id,
            capability=PLUGIN_GUARD_CAPABILITY,
            callable_name=handler_name,
            actor_user_id=actor_user_id,
        )
        with InvocationContextManager(invocation), ExitStack() as bindings:
            if self.plugin is not None:
                bindings.enter_context(bind_plugin(self.plugin))
                bindings.enter_context(bind_context(self.plugin._bound_sdk_context()))
            return PluginSandbox().execute_safe(
                self.plugin_id,
                func,
                *args,
                permissions=list(self.permissions),
                plugin_dir=self.plugin_dir,
                sandbox_disabled=self.sandbox_disabled,
                timeout=PLUGIN_GUARD_TIMEOUT_SECONDS,
            )


class PluginGuardHandlers:
    """把插件 SDK 处理函数适配为宿主 Guard handler 对象。"""

    def __init__(
        self,
        runtime: PluginGuardRuntime,
        kind_id: str,
        handlers: Mapping[str, Callable],
    ) -> None:
        """绑定插件运行时、完整 kind ID 与处理函数表。

        Args:
            runtime: 插件 Guard 运行时上下文。
            kind_id: 带插件前缀的完整 kind ID。
            handlers: SDK 注册的处理函数映射。
        """
        self._runtime = runtime
        self._kind_id = kind_id
        self._handlers = dict(handlers)

    def _handler(self, name: str) -> Callable:
        """返回已登记的处理函数；缺失时抛 AttributeError 供宿主探测。"""
        func = self._handlers.get(name)
        if func is None:
            raise AttributeError(name)
        return func

    def summary(self, payload: Mapping[str, object]) -> str:
        """返回操作摘要。"""
        try:
            func = self._handler("summary")
        except AttributeError:
            return self._kind_id
        result = self._runtime.invoke("summary", func, dict(payload))
        return str(result or self._kind_id)[:255]

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle | None:
        """返回插件预览；插件 UI 模式下允许为空，dict 输入严格校验并清洗。"""
        try:
            func = self._handler("preview")
        except AttributeError:
            return None
        result = self._runtime.invoke("preview", func, dict(payload), int(risk))
        if result is None:
            return None
        if isinstance(result, PreviewBundle):
            return sanitize_preview_bundle(result)
        if isinstance(result, guard_sdk.PreviewBundle):
            return parse_plugin_preview(result.to_dict())
        if isinstance(result, Mapping):
            return parse_plugin_preview(result)
        raise ValueError("插件 preview 必须返回字典或 None")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """调用插件失效检查并归一化结论。"""
        func = self._handler("invalidation")
        result = self._runtime.invoke("invalidation", func, dict(payload))
        if isinstance(result, guard_sdk.InvalidationVerdict):
            return InvalidationVerdict(valid=bool(result.valid), reason=str(result.reason)[:255])
        if isinstance(result, Mapping):
            return InvalidationVerdict(
                valid=bool(result.get("valid")),
                reason=str(result.get("reason") or "")[:255],
            )
        if isinstance(result, bool):
            return InvalidationVerdict(valid=result)
        raise ValueError("插件失效检查必须返回 InvalidationVerdict、映射或布尔值")

    def revise(
        self,
        old_payload: Mapping[str, object],
        new_payload: Mapping[str, object],
    ) -> None:
        """调用插件修订校验；插件抛异常即视为拒绝。"""
        func = self._handler("revise")
        self._runtime.invoke("revise", func, dict(old_payload), dict(new_payload))

    def undo(self, context: UndoContext) -> UndoResult:
        """调用插件撤销函数。"""
        func = self._handler("undo")
        result = self._runtime.invoke_for_user(
            "undo",
            func,
            context.actor.user_id,
            guard_sdk.UndoContext(
                guard_id=context.guard_id,
                revision=context.revision,
                kind_id=context.kind_id,
                payload=dict(context.payload),
                actor_user_id=context.actor.user_id,
            ),
        )
        if isinstance(result, guard_sdk.UndoResult):
            return UndoResult(ok=bool(result.ok), detail=dict(result.detail))
        if isinstance(result, Mapping):
            return UndoResult(ok=bool(result.get("ok")), detail=dict(result))
        return UndoResult(ok=True)

    def on_terminal(self, context: TerminalContext) -> None:
        """调用插件终态收敛函数。"""
        func = self._handler("on_terminal")
        self._runtime.invoke_for_user(
            "on_terminal",
            func,
            context.actor.user_id,
            guard_sdk.TerminalContext(
                guard_id=context.guard_id,
                kind_id=context.kind_id,
                status=context.status,
                reason=context.reason,
                payload=dict(context.payload),
                actor_user_id=context.actor.user_id,
            ),
        )

    def execute(self, context: ExecuteContext) -> ExecuteResult:
        """在插件沙箱内执行操作并归一化结果。"""
        func = self._handler("execute")
        result = self._runtime.invoke_for_user(
            "execute",
            func,
            context.actor.user_id,
            guard_sdk.ExecuteContext(
                guard_id=context.guard_id,
                revision=context.revision,
                kind_id=context.kind_id,
                payload=dict(context.payload),
                payload_hash=context.payload_hash,
                actor_user_id=context.actor.user_id,
                approved_by=tuple(context.approved_by),
                idempotency_key=context.idempotency_key,
            ),
        )
        if isinstance(result, guard_sdk.ExecuteResult):
            return ExecuteResult(
                ok=bool(result.ok),
                accepted=bool(result.accepted),
                status=str(result.status or ""),
                detail=dict(result.detail),
            )
        if isinstance(result, Mapping):
            detail = result.get("detail")
            return ExecuteResult(
                ok=bool(result.get("ok")),
                accepted=bool(result.get("accepted", False)),
                status=str(result.get("status") or ""),
                detail=dict(detail) if isinstance(detail, Mapping) else {},
            )
        if result is None:
            return ExecuteResult(ok=True)
        raise ValueError("插件执行器必须返回 ExecuteResult、映射或 None")


class PluginApprovalBackend:
    """把插件解析出的后端对象适配为团队审批后端协议。"""

    def __init__(
        self,
        runtime: PluginGuardRuntime,
        backend_id: str,
        factory: Callable,
    ) -> None:
        """绑定运行时、后端 ID 与插件后端工厂。

        Args:
            runtime: 插件 Guard 运行时上下文。
            backend_id: 带插件前缀的后端 ID。
            factory: 解析插件后端对象的工厂函数。
        """
        self.backend_id = backend_id
        self._runtime = runtime
        self._factory = factory

    def _backend(self) -> object:
        """实例化插件后端对象。"""
        return self._runtime.invoke("approval_backend.resolve", self._factory)

    def open(self, req: BackendOpen) -> BackendHandle:
        """调用插件创建外部审批单。"""
        backend = self._backend()
        try:
            method = backend.open
        except AttributeError as exc:
            raise ValueError("审批后端缺少 open 方法") from exc
        result = self._runtime.invoke("approval_backend.open", method, {
            "request_id": req.request_id,
            "kind_id": req.kind_id,
            "risk": req.risk,
            "summary": req.summary,
            "scope_kind": req.scope_kind,
            "scope_id": req.scope_id,
            "policy_snapshot": dict(req.policy_snapshot),
        })
        if not isinstance(result, Mapping):
            raise ValueError("审批后端 open 必须返回映射")
        return BackendHandle(
            backend_id=self.backend_id,
            request_id=req.request_id,
            external_ref=str(result.get("external_ref") or ""),
        )

    def cancel(self, handle: BackendHandle, reason: str) -> None:
        """调用插件取消外部审批单。"""
        backend = self._backend()
        try:
            method = backend.cancel
        except AttributeError:
            return
        self._runtime.invoke(
            "approval_backend.cancel",
            method,
            {"request_id": handle.request_id, "external_ref": handle.external_ref},
            reason,
        )

    def status(self, handle: BackendHandle) -> BackendStatus:
        """调用插件查询外部审批状态。"""
        backend = self._backend()
        try:
            method = backend.status
        except AttributeError as exc:
            raise ValueError("审批后端缺少 status 方法") from exc
        result = self._runtime.invoke(
            "approval_backend.status",
            method,
            {"request_id": handle.request_id, "external_ref": handle.external_ref},
        )
        if not isinstance(result, Mapping):
            raise ValueError("审批后端 status 必须返回映射")
        return BackendStatus(
            status=str(result.get("status") or ""),
            external_ref=str(result.get("external_ref") or handle.external_ref),
            detail=dict(result.get("detail") or {}),
            actor_user_id=(
                int(result["actor_user_id"])
                if result.get("actor_user_id") is not None
                else None
            ),
            note=str(result.get("note") or ""),
        )


def _preload_contract_modules(
    plugin_id: str,
    plugin_dir: str,
    permissions: tuple[str, ...],
    sandbox_disabled: bool,
    contract: PluginGuardContract,
) -> None:
    """导入契约引用的插件子模块，确保装饰器先于 handler 快照执行。"""
    references: list[str] = []
    for scope in contract.scopes:
        references.extend(item for item in (scope.reviewers, scope.viewers) if item)
    references.extend(item.resolve for item in contract.reviewer_sources if item.resolve)
    references.extend(item.resolve for item in contract.assessors if item.resolve)
    if contract.approval_backend is not None:
        references.append(contract.approval_backend.resolve)
    modules = sorted({reference.split(":", 1)[0] for reference in references})
    for module_part in modules:
        if not module_part.startswith("backend."):
            raise ValueError("guard resolve 必须引用 backend.* 模块")
        module_name = f"plugins.{plugin_id}.{module_part}"
        token = enter_plugin_context(
            plugin_id,
            list(permissions),
            plugin_dir,
            sandbox_disabled,
        )
        try:
            with runtime_guard(), trusted_internal_imports():
                importlib.import_module(module_name)
        finally:
            exit_plugin_context(token)


def _risk_value(value: object) -> Risk:
    """把字符串或整数风险等级解析为 Risk。"""
    if isinstance(value, Risk):
        return value
    if isinstance(value, str):
        normalized = value.strip().upper()
        try:
            return Risk[normalized]
        except KeyError as exc:
            raise ValueError(f"未知风险等级: {value!r}") from exc
    return Risk.parse(value)


def _resolve_plugin_callable(
    plugin_id: str,
    plugin_dir: str,
    permissions: tuple[str, ...],
    sandbox_disabled: bool,
    reference: str,
    *,
    field: str,
) -> Callable:
    """解析 ``backend.module:function`` 形式并导入插件子模块。"""
    module_part, attribute = reference.split(":", 1)
    if not module_part.startswith("backend."):
        raise ValueError(f"{field} 必须引用 backend.* 模块")
    module_name = f"plugins.{plugin_id}.{module_part}"
    token = enter_plugin_context(
        plugin_id,
        list(permissions),
        plugin_dir,
        sandbox_disabled,
    )
    try:
        with runtime_guard(), trusted_internal_imports():
            module = importlib.import_module(module_name)
    finally:
        exit_plugin_context(token)
    target = vars(module).get(attribute)
    if not callable(target):
        raise ValueError(f"{field} 引用的 {reference} 不存在或不可调用")
    return target


def _resolver_from_contract(
    runtime: PluginGuardRuntime,
    reference: str,
    field: str,
) -> Callable:
    """解析契约中的 resolver，并绑定到插件运行时。"""
    func = _resolve_plugin_callable(
        runtime.plugin_id,
        runtime.plugin_dir,
        runtime.permissions,
        runtime.sandbox_disabled,
        reference,
        field=field,
    )
    label = f"{field}:{reference}"

    def resolver(*args: object) -> object:
        """转换 ScopeRef 参数后在插件运行时内执行 resolver。"""
        converted = tuple(
            _scope_payload(argument) if isinstance(argument, ScopeRef) else argument
            for argument in args
        )
        return runtime.invoke(label, func, *converted)

    return resolver


def _sdk_scope_callable(runtime: PluginGuardRuntime, name: str, func: Callable) -> Callable:
    """把 SDK 范围解析函数包装为宿主调用形式。"""

    def resolver(scope: ScopeRef) -> frozenset[int]:
        """转换范围载荷执行 SDK 函数并归一化用户 ID 集合。"""
        result = runtime.invoke(name, func, _scope_payload(scope))
        return _user_ids(result)

    return resolver


def _scope_payload(scope: ScopeRef) -> dict[str, object]:
    """把宿主范围转换为插件可读映射。"""
    parent = None
    if scope.parent is not None:
        parent = _scope_payload(scope.parent)
    return {"kind": scope.kind, "id": scope.id, "parent": parent}


def _user_ids(value: object) -> frozenset[int]:
    """归一化插件返回的用户 ID 集合。"""
    if value is None:
        return frozenset()
    if isinstance(value, (str, bytes)):
        raise ValueError("审批人/可见者解析必须返回用户 ID 集合")
    result: set[int] = set()
    if isinstance(value, Iterable):
        for item in value:
            result.add(int(item))
    else:
        result.add(int(value))
    return frozenset(result)


def _scope_provider(
    runtime: PluginGuardRuntime,
    declaration: PluginGuardScopeDeclaration,
    scope_kind: str,
) -> ScopeProviderSpec:
    """构造插件范围提供者。"""
    scope_extensions = runtime.extensions.get("scope_reviewers", {})
    viewer_extensions = runtime.extensions.get("scope_viewers", {})
    reviewers_func = scope_extensions.get(declaration.kind)
    viewers_func = viewer_extensions.get(declaration.kind)
    reviewers = None
    viewers = None
    if declaration.reviewers:
        reviewers = _resolver_from_contract(
            runtime, declaration.reviewers, f"guard.scopes.{declaration.kind}.reviewers",
        )
    elif reviewers_func is not None:
        reviewers = _sdk_scope_callable(
            runtime, f"scope_reviewers:{declaration.kind}", reviewers_func,
        )
    if declaration.viewers:
        viewers = _resolver_from_contract(
            runtime, declaration.viewers, f"guard.scopes.{declaration.kind}.viewers",
        )
    elif viewers_func is not None:
        viewers = _sdk_scope_callable(
            runtime, f"scope_viewers:{declaration.kind}", viewers_func,
        )
    return ScopeProviderSpec(kind=scope_kind, owner=runtime.plugin_id, reviewers=reviewers, viewers=viewers)


def _reviewer_source(
    runtime: PluginGuardRuntime,
    declaration: PluginGuardReviewerSourceDeclaration,
    source_id: str,
) -> ReviewerSourceSpec:
    """构造插件审批人来源。"""
    func = runtime.extensions.get("reviewer_source", {}).get(declaration.id)
    if func is not None:
        def resolver(scope, context=None):
            """执行 SDK 审批人来源函数并归一化返回的用户 ID 集合。"""
            result = runtime.invoke(
                f"reviewer_source:{declaration.id}",
                func,
                _scope_payload(scope) if scope is not None else None,
                dict(context or {}),
            )
            return _user_ids(result)
        resolver_func: Callable = resolver
    elif declaration.resolve:
        resolver_func = _resolver_from_contract(
            runtime, declaration.resolve, f"guard.reviewer_sources.{declaration.id}",
        )
    else:
        raise ValueError(
            f"guard.reviewer_sources.{declaration.id} 需要 resolve 或 @guard.reviewer_source"
        )
    return ReviewerSourceSpec(
        id=source_id,
        owner=runtime.plugin_id,
        label_key=f"plugin.guard.reviewer_source.{runtime.plugin_id}.{declaration.id}",
        resolver=resolver_func,
    )


def _risk_assessor(
    runtime: PluginGuardRuntime,
    declaration: PluginGuardAssessorDeclaration,
    assessor_id: str,
) -> RiskAssessorSpec:
    """构造插件风险评估器。"""
    func = runtime.extensions.get("assessor", {}).get(declaration.id)
    if func is None:
        if not declaration.resolve:
            raise ValueError(
                f"guard.assessors.{declaration.id} 需要 resolve 或 @guard.assessor"
            )
        func = _resolve_plugin_callable(
            runtime.plugin_id,
            runtime.plugin_dir,
            runtime.permissions,
            runtime.sandbox_disabled,
            declaration.resolve,
            field=f"guard.assessors.{declaration.id}.resolve",
        )

    def assessor(kind: GuardKindSpec, payload: Mapping[str, object]) -> RiskFinding | None:
        """执行插件评估函数并归一化风险评估结果。"""
        result = runtime.invoke(
            f"assessor:{declaration.id}",
            func,
            kind.id,
            dict(payload),
        )
        if result is None:
            return None
        if isinstance(result, guard_sdk.RiskFinding):
            return RiskFinding(
                assessor_id=f"plugin:{runtime.plugin_id}/{declaration.id}",
                risk=_risk_value(result.risk),
                explanation=str(result.message)[:500],
                categories=(str(result.code)[:128],) if result.code else (),
            )
        if isinstance(result, Mapping):
            categories = result.get("categories")
            return RiskFinding(
                assessor_id=f"plugin:{runtime.plugin_id}/{declaration.id}",
                risk=_risk_value(result.get("risk")),
                explanation=str(result.get("message") or result.get("code") or "")[:500],
                categories=tuple(str(item)[:128] for item in categories) if isinstance(categories, (list, tuple)) else (),
            )
        raise ValueError("插件评估器必须返回 RiskFinding、映射或 None")

    return RiskAssessorSpec(
        id=assessor_id,
        owner=runtime.plugin_id,
        applies_to=declaration.applies_to,
        assessor=assessor,
    )


def _build_contract(
    plugin_id: str,
    manifest: Mapping[str, object],
    runtime: PluginGuardRuntime,
) -> PluginGuardContract:
    """解析并校验插件契约与 handler 覆盖情况。"""
    contract = normalize_api_v2_guard_contract(manifest, plugin_id=plugin_id)
    for declaration in contract.kinds:
        handlers = runtime.handlers.get(declaration.id, {})
        if "summary" not in handlers:
            raise ValueError(f"Guard kind {declaration.id} 缺少 summary 处理函数")
        if declaration.async_capable and "execute" not in handlers:
            raise ValueError(f"Guard kind {declaration.id} 缺少 execute 处理函数")
        if declaration.revisable and "revise" not in handlers:
            raise ValueError(f"Guard kind {declaration.id} 声明可修订但缺少 revise 处理函数")
        if declaration.undoable and "undo" not in handlers:
            raise ValueError(f"Guard kind {declaration.id} 声明可撤销但缺少 undo 处理函数")
    event_handlers = runtime.extensions.get("event", {})
    for event_name in contract.event_subscriptions:
        if event_name not in event_handlers:
            raise ValueError(f"Guard 事件订阅 {event_name} 缺少 @guard.on_event 处理函数")
    return contract


def _assert_local_schema_refs(value: object, *, field: str) -> None:
    """拒绝插件 JSON Schema 中的外部引用，避免校验时发起网络请求。"""
    if isinstance(value, Mapping):
        for key, item in value.items():
            if key in {"$ref", "$id"}:
                text = str(item or "").strip()
                if not text.startswith("#"):
                    raise ValueError(f"{field} 不允许外部 $ref/$id: {text[:120]}")
            _assert_local_schema_refs(item, field=field)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_local_schema_refs(item, field=field)


def _load_payload_schema(plugin_dir: str, relative_path: str) -> Mapping[str, object]:
    """读取插件目录内的 JSON Schema；越界或非对象失败关闭。"""
    root = Path(plugin_dir).resolve()
    target = (root / relative_path).resolve()
    if root not in target.parents:
        raise ValueError(f"guard payload_schema 越出插件目录: {relative_path}")
    if not target.is_file():
        raise ValueError(f"guard payload_schema 不存在: {relative_path}")
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"guard payload_schema 无法解析: {relative_path}") from exc
    if not isinstance(data, Mapping):
        raise ValueError(f"guard payload_schema 必须是 JSON 对象: {relative_path}")
    _assert_local_schema_refs(data, field=f"guard payload_schema {relative_path}")
    return data


def _plugin_default_policy(scope_kind: str) -> dict[Risk, RiskPolicy] | None:
    """为 system 范围的插件类型提供审批人策略。

    system 范围没有范围审批人；若沿用预设策略会因无法解析审批人而降级成
    发起人自确认。插件业务审批统一交给持有审批权限的用户，禁止自审。
    """
    if scope_kind != "system":
        return None
    return {
        Risk.HIGH: RiskPolicy(
            outcome="approval",
            stages=(
                StagePolicy(
                    sources=(ReviewerSourceRef("permission", "approval.review"),),
                    quorum="n",
                    required=1,
                ),
            ),
        ),
        Risk.CRITICAL: RiskPolicy(
            outcome="approval",
            confirm_strength=ConfirmStrength.TYPE_PHRASE,
            step_up_required=True,
            stages=(
                StagePolicy(
                    sources=(
                        ReviewerSourceRef("permission", "approval.review"),
                        ReviewerSourceRef("role", "admin"),
                    ),
                    quorum="n",
                    required=1,
                ),
            ),
            grantable=False,
        ),
    }


def _kind_spec(
    runtime: PluginGuardRuntime,
    declaration: PluginGuardKindDeclaration,
) -> GuardKindSpec:
    """把插件 kind 声明转换为宿主 GuardKindSpec。"""
    full_kind_id = f"plugin:{runtime.plugin_id}/{declaration.id}"
    prefixed_assessors = tuple(
        f"plugin:{runtime.plugin_id}/{assessor_id}"
        for assessor_id in declaration.assessors
    )
    return GuardKindSpec(
        id=full_kind_id,
        owner=runtime.plugin_id,
        label_key=f"plugin.guard.kind.{runtime.plugin_id}.{declaration.id}",
        payload_schema=_load_payload_schema(runtime.plugin_dir, declaration.payload_schema),
        base_risk=_risk_value(declaration.base_risk),
        scope_kind=declaration.scope_kind,
        assessors=prefixed_assessors,
        grant_match_fields=declaration.grant_match_fields,
        revisable=declaration.revisable,
        undoable=declaration.undoable,
        async_capable=declaration.async_capable,
        interactive_capable=declaration.interactive,
        default_policy=_plugin_default_policy(declaration.scope_kind),
        handlers=PluginGuardHandlers(
            runtime,
            full_kind_id,
            runtime.handlers.get(declaration.id, {}),
        ),
        labels=dict(declaration.label),
        ui_component=declaration.ui_component,
        plugin_dir=runtime.plugin_dir,
    )


def _guard_event_dict(payload: object) -> dict[str, object]:
    """把 Guard 事件载荷转换为插件可读字典。"""
    from src.apps.core.guard.contracts import GuardEventPayload

    if not isinstance(payload, GuardEventPayload):
        return {}
    scope = payload.scope
    return {
        "guard_id": payload.guard_id,
        "subsystem": payload.subsystem,
        "kind_id": payload.kind_id,
        "kind_owner": payload.kind_owner,
        "scope": _scope_payload(scope) if scope is not None else None,
        "risk": int(payload.risk),
        "status": payload.status,
        "revision": payload.revision,
        "stage_index": payload.stage_index,
        "actor_user_id": payload.actor_user_id,
        "requester_user_id": payload.requester_user_id,
        "summary": payload.summary,
        "link": payload.link,
    }


def _register_event_subscriptions(
    runtime: PluginGuardRuntime,
    contract: PluginGuardContract,
) -> None:
    """把插件声明的 Guard 事件订阅挂到宿主事件总线。"""
    from src.apps.core.events.bus import default_event_bus

    handlers = runtime.extensions.get("event", {})
    for event_name in contract.event_subscriptions:
        func = handlers[event_name]

        def subscriber(event, *, name=event_name, handler=func) -> None:
            """把宿主事件载荷转为字典后经沙箱调用插件订阅处理函数。"""
            data = _guard_event_dict(event.payload)
            if not data:
                return
            runtime.invoke(f"event:{name}", handler, data)

        default_event_bus.subscribe(event_name, subscriber)
        _GUARD_EVENT_SUBSCRIBERS.setdefault(runtime.plugin_id, []).append(
            (event_name, subscriber)
        )


def _unregister_event_subscriptions(plugin_id: str) -> None:
    """移除插件的 Guard 事件订阅。"""
    from src.apps.core.events.bus import default_event_bus

    for event_name, subscriber in _GUARD_EVENT_SUBSCRIBERS.pop(plugin_id, []):
        subscribers = default_event_bus._subscribers.get(event_name)
        if not subscribers:
            continue
        default_event_bus._subscribers[event_name] = [
            item for item in subscribers if item is not subscriber
        ]


def register_plugin_guard(
    plugin_id: str,
    manifest: Mapping[str, object],
    *,
    plugin_dir: str,
    permissions: Iterable[str],
    sandbox_disabled: bool,
    registry: GuardRegistry | None = None,
    plugin: BasePlugin | None = None,
) -> PluginGuardContract:
    """注册插件 Guard 契约；失败时整体回滚并提供明确错误。"""
    from src.apps.core.guard.registry import default_guard_registry

    if plugin is not None and plugin.plugin_id != plugin_id:
        raise ValueError("Guard 回调的插件实例与注册主体不匹配")
    active_registry = registry or default_guard_registry()
    permissions_tuple = tuple(str(item) for item in permissions)
    contract = normalize_api_v2_guard_contract(manifest, plugin_id=plugin_id)
    _preload_contract_modules(
        plugin_id,
        plugin_dir,
        permissions_tuple,
        sandbox_disabled,
        contract,
    )
    runtime = PluginGuardRuntime(
        plugin_id=plugin_id,
        plugin_dir=plugin_dir,
        permissions=permissions_tuple,
        sandbox_disabled=bool(sandbox_disabled),
        handlers=guard_sdk.registered_handlers(plugin_id),
        extensions=guard_sdk.registered_extensions(plugin_id),
        plugin=plugin,
    )
    contract = _build_contract(plugin_id, manifest, runtime)
    if not any((
        contract.kinds,
        contract.scopes,
        contract.reviewer_sources,
        contract.assessors,
        contract.approval_backend,
    )):
        return contract

    registered_kinds: list[str] = []
    try:
        for declaration in contract.kinds:
            spec = _kind_spec(runtime, declaration)
            active_registry.register_kind(spec)
            registered_kinds.append(spec.id)
        for declaration in contract.scopes:
            scope_kind = f"plugin:{plugin_id}/{declaration.kind}"
            active_registry.register_scope_provider(
                _scope_provider(runtime, declaration, scope_kind)
            )
        for declaration in contract.reviewer_sources:
            active_registry.register_reviewer_source(
                _reviewer_source(
                    runtime,
                    declaration,
                    f"plugin:{plugin_id}/{declaration.id}",
                )
            )
        for declaration in contract.assessors:
            active_registry.register_risk_assessor(
                _risk_assessor(
                    runtime,
                    declaration,
                    f"plugin:{plugin_id}/{declaration.id}",
                )
            )
        if contract.approval_backend is not None:
            backend_id = f"plugin:{plugin_id}/{contract.approval_backend.id}"
            backend_factory = _resolve_plugin_callable(
                plugin_id,
                plugin_dir,
                runtime.permissions,
                sandbox_disabled,
                contract.approval_backend.resolve,
                field="guard.approval_backend.resolve",
            )
            active_registry.register_backend(
                GuardBackendRegistration(
                    backend_id=backend_id,
                    owner=plugin_id,
                    factory=lambda: PluginApprovalBackend(runtime, backend_id, backend_factory),
                )
            )
        _register_event_subscriptions(runtime, contract)
    except Exception:
        _unregister_event_subscriptions(plugin_id)
        active_registry.unregister_owner(plugin_id)
        raise
    Log.debug(
        f"[PluginGuard] 插件 {plugin_id} 注册 {len(registered_kinds)} 个 kind、"
        f"{len(contract.scopes)} 个范围、{len(contract.reviewer_sources)} 个审批人来源"
    )
    return contract


def unregister_plugin_guard(plugin_id: str, registry: GuardRegistry | None = None) -> int:
    """移除插件注册的全部 Guard 类型与扩展点。"""
    from src.apps.core.guard.registry import default_guard_registry

    active_registry = registry or default_guard_registry()
    removed = active_registry.unregister_owner(plugin_id)
    _unregister_event_subscriptions(plugin_id)
    guard_sdk.clear_registered_handlers(plugin_id)
    return removed
