"""插件委托操作与业务审批在 Guard 中的宿主桥。

旧实现把「插件委托」登记成一条 ``plugin_delegated_operation`` 的
``ApprovalRequest`` 行，审批生命周期与业务语义混在旧表里。本模块把这类
操作收口到 Guard：

* ``plugin.delegated.execute``：一次已批准的插件委托执行绑定（只登记、
  不真正执行，真正的执行仍由 Node 安装器在既有调用点完成）。
* 插件业务审批：由插件在 ``plugin.yaml`` 声明 ``plugin:<id>/<kind>``，
  执行器由插件用 ``@guard.executor`` 注册；本模块只负责发起、查询和
  以最终用户身份投票，不再提供宿主通用审批类型。

兼容服务 ``resolve_approved_delegation`` 统一按「GuardRequest 已批准 /
GuardConfirmation 已确认」的顺序解析委托，供 Node 安装器在事务内校验；
旧 ``ApprovalRequest`` 表已由 P6 数据迁移转入 Guard 并删除，不再读取。
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.core.guard.canonical import (
    normalized_payload,
    payload_hash as compute_payload_hash,
)
from src.apps.core.guard.contracts import (
    ActorKind,
    ConfirmStrength,
    ExecuteContext,
    ExecuteResult,
    GrantLifetime,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    KeyValues,
    Outcome,
    PreviewBundle,
    RequestStatus,
    Risk,
    RiskPolicy,
    ScopeRef,
    TerminalContext,
)
from src.apps.core.guard.models import (
    GuardConfirmation,
    GuardRequest,
    GuardRequestRevision,
    GuardVote,
)
from src.apps.core.guard.registry import (
    GuardRegistry,
    GuardRegistryError,
    build_registry,
    default_guard_registry,
)
from src.apps.core.guard.services import grants
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.core.guard.services.policy import policy_to_dict, resolve_policy
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError, PluginValidationError
from src.plugin_sdk.system.approval_execution import canonical_hook_payload


DELEGATION_KIND_ID = "plugin.delegated.execute"
DELEGATION_SUBJECT_TYPE = "plugin_delegated_operation"
DELEGATION_SCHEMA = 1

_DELEGATION_SCOPE = ScopeRef(kind="system", id="plugin")
_APPROVED_REQUEST_STATUSES = frozenset(
    {
        RequestStatus.APPROVED.value,
        RequestStatus.DISPATCHED.value,
        RequestStatus.SUCCEEDED.value,
    }
)
_CONFIRMABLE_STATUSES = frozenset({"confirmed", "dispatched", "succeeded"})
TERMINAL_REQUEST_STATUSES = frozenset(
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
_CONSUMED_KEY = "delegation_consumed_at"
_DIGEST_PATTERN = re.compile(r"^[0-9a-f]{64}$")


class DelegationConflictError(ValueError):
    """委托幂等键已绑定到不同的操作内容。"""


@dataclass(frozen=True)
class PluginDelegatedExecutePayload:
    """委托执行 ``plugin.delegated.execute`` 的冻结 payload。"""

    execution_task_uuid: str
    plugin_id: str
    kind: str
    schema: int
    hook: str
    system_service: str
    system_operation: str
    payload_digest: str
    requester_user_id: int
    schema_payload: Mapping[str, object]

    def __post_init__(self) -> None:
        """校验并冻结委托 payload 的各字段，确保委托绑定合法。"""
        for value, field in (
            (self.execution_task_uuid, "execution_task_uuid"),
            (self.plugin_id, "plugin_id"),
            (self.kind, "kind"),
            (self.hook, "hook"),
            (self.system_service, "system_service"),
            (self.system_operation, "system_operation"),
        ):
            if type(value) is not str or not value.strip():
                raise ValueError(f"{field} 不能为空")
        if type(self.schema) is not int or self.schema != DELEGATION_SCHEMA:
            raise ValueError("委托 schema 版本无效")
        if self.kind != DELEGATION_SUBJECT_TYPE:
            raise ValueError("委托 kind 无效")
        if type(self.payload_digest) is not str or not _DIGEST_PATTERN.fullmatch(
            self.payload_digest
        ):
            raise ValueError("委托 payload 摘要无效")
        if (
            type(self.requester_user_id) is not int
            or isinstance(self.requester_user_id, bool)
            or self.requester_user_id <= 0
        ):
            raise ValueError("委托 requester 无效")
        if not isinstance(self.schema_payload, Mapping):
            raise TypeError("委托 schema_payload 必须是映射")


@dataclass(frozen=True)
class PluginBusinessApprovalPayload:
    """插件业务审批的冻结 payload。"""

    operation: str
    resource_id: str
    owner_plugin_id: str
    requester_user_id: int
    idempotency_token: str
    payload_digest: str
    context: Mapping[str, object]

    def __post_init__(self) -> None:
        """校验并冻结业务审批 payload 的各字段，确保审批请求合法。"""
        if type(self.operation) is not str or not 1 <= len(self.operation) <= 128:
            raise ValueError("审批主题非法")
        if type(self.resource_id) is not str or len(self.resource_id) > 255:
            raise ValueError("审批资源标识非法")
        if type(self.owner_plugin_id) is not str or len(self.owner_plugin_id) > 128:
            raise ValueError("审批归属插件非法")
        if (
            type(self.requester_user_id) is not int
            or isinstance(self.requester_user_id, bool)
            or self.requester_user_id < 0
        ):
            raise ValueError("审批请求者无效")
        if type(self.idempotency_token) is not str or len(self.idempotency_token) > 255:
            raise ValueError("审批幂等令牌非法")
        if type(self.payload_digest) is not str or not _DIGEST_PATTERN.fullmatch(
            self.payload_digest
        ):
            raise ValueError("审批 payload 摘要无效")
        if not isinstance(self.context, Mapping):
            raise TypeError("审批 context 必须是映射")


def _as_uuid(value: str) -> UUID | None:
    """把字符串解析为 UUID；非法值返回 None。"""
    try:
        return UUID(str(value))
    except (TypeError, ValueError, AttributeError):
        return None


def _current_row_result(guard_id: str) -> Mapping[str, object] | None:
    """读取 Guard 行上已保存的结果，用于 no-op 执行时保留消费标记。"""
    row_uuid = _as_uuid(guard_id)
    if row_uuid is None:
        return None
    request = GuardRequest.objects.filter(id=row_uuid).values_list("result", flat=True).first()
    if request is not None:
        return request if isinstance(request, Mapping) else None
    confirmation = GuardConfirmation.objects.filter(id=row_uuid).values_list(
        "result", flat=True
    ).first()
    return confirmation if isinstance(confirmation, Mapping) else None


class PluginDelegatedExecuteGuard:
    """插件委托执行绑定的 Guard 处理函数。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """委托绑定属于系统范围。"""
        return _DELEGATION_SCOPE

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示被委托的插件操作与影响评估。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle

        plugin_id = str(payload.get("plugin_id") or "")
        hook = str(payload.get("hook") or "")
        system_service = str(payload.get("system_service") or "")
        system_operation = str(payload.get("system_operation") or "")
        execution_task_uuid = str(payload.get("execution_task_uuid") or "")
        payload_digest = str(payload.get("payload_digest") or "")

        kv_items = (
            ("插件 ID", plugin_id or "-"),
            ("Hook", hook or "-"),
            ("系统服务", system_service or "-"),
            ("系统操作", system_operation or "-"),
            ("委托任务 UUID", execution_task_uuid or "-"),
            ("载荷摘要", payload_digest[:16] if payload_digest else "-"),
        )
        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="delegate_plugin",
                object_kind="plugin",
                count=1,
                object_label=plugin_id or None,
            ),
            blocks=(
                KeyValues(items=kv_items),
                ImpactBlock(
                    reversible=False,
                    factors=(
                        ImpactFactor(
                            label_key="guard.impact.plugin_delegation",
                            risk=risk,
                            detail=f"插件 {plugin_id or '-'} 将经由 {hook or '-'} 委托执行宿主操作 {system_service}.{system_operation}",
                        ),
                    ),
                ),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return (
            f"插件委托：{payload.get('plugin_id')} "
            f"{payload.get('system_service')}.{payload.get('system_operation')}"
        )[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """仅接受执行请求，真正的执行由 Node 安装器在既有调用点完成。"""
        detail: dict[str, object] = {"status": "accepted"}
        stored = _current_row_result(ctx.guard_id)
        if stored is not None and stored.get(_CONSUMED_KEY):
            # 派发流程会用 result 覆盖行结果，这里把消费标记带回去，
            # 否则「已消费委托」会在一次异步派发后丢失。
            detail[_CONSUMED_KEY] = stored[_CONSUMED_KEY]
        return ExecuteResult(ok=True, accepted=True, status="accepted", detail=detail)

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """当 payload 结构不一致时失效。"""
        try:
            _validated_delegation_payload(payload)
        except (TypeError, ValueError):
            return InvalidationVerdict(valid=False, reason="invalid_payload")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """委托记录无需额外收敛：消费方以 Guard 状态为准。"""
        return None


def build_plugin_delegated_execute_kind() -> GuardKindSpec:
    """返回插件委托执行的受控操作类型声明。"""
    return GuardKindSpec(
        id=DELEGATION_KIND_ID,
        owner="plugin",
        label_key="guard.kinds.pluginDelegatedExecute",
        payload_schema=PluginDelegatedExecutePayload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(
            "execution_task_uuid",
            "plugin_id",
            "payload_digest",
            "requester_user_id",
        ),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        default_policy={
            # 委托绑定是「Agent 审批已通过后的登记」：人工确认只需点击，
            # 不允许策略把它降级成自动放行；需要二次验证的委托由调用方
            # 以 CRITICAL 声明风险。
            Risk.HIGH: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.CLICK,
                cooldown_seconds=0,
            ),
            Risk.CRITICAL: RiskPolicy(
                outcome="confirm",
                confirm_strength=ConfirmStrength.TYPE_PHRASE,
                cooldown_seconds=10,
                step_up_required=True,
            ),
        },
        handlers=PluginDelegatedExecuteGuard,
    )


def delegation_guard_registry() -> GuardRegistry:
    """返回包含插件委托类型的 Guard 注册表。

    插件业务审批类型由各插件在 ``plugin.yaml`` 声明并注册到默认注册表，
    这里只补齐宿主内部的委托绑定类型。
    """
    base = default_guard_registry()
    extra = tuple(
        kind
        for kind in (build_plugin_delegated_execute_kind(),)
        if kind.id not in base.kinds
    )
    if not extra:
        return base
    return build_registry(
        kinds=tuple(base.kinds.values()) + extra,
        scope_providers=tuple(base.scope_providers.values()),
        reviewer_sources=tuple(base.reviewer_sources.values()),
        risk_assessors=tuple(base.risk_assessors.values()),
        backends=tuple(base.backends.values()),
    )


def _validated_delegation_payload(
    payload: Mapping[str, object],
) -> PluginDelegatedExecutePayload:
    """把映射校验为冻结的委托 payload。"""
    return PluginDelegatedExecutePayload(**dict(payload))


def _binding_from_guard_payload(
    payload: object,
    *,
    row_payload_hash: str = "",
) -> dict[str, object] | None:
    """从 Guard payload 还原兼容旧契约的绑定上下文。"""
    if not isinstance(payload, Mapping):
        return None
    if row_payload_hash and compute_payload_hash(payload) != row_payload_hash:
        return None
    try:
        validated = _validated_delegation_payload(payload)
    except (TypeError, ValueError):
        return None
    schema_payload = validated.schema_payload
    if not isinstance(schema_payload, Mapping):
        return None
    expected = {
        "schema": validated.schema,
        "kind": validated.kind,
        "target_plugin_id": validated.plugin_id,
        "hook_name": validated.hook,
        "system_service": validated.system_service,
        "system_operation": validated.system_operation,
        "hook_payload_digest": validated.payload_digest,
        "final_user_id": validated.requester_user_id,
        "execution_task_uuid": validated.execution_task_uuid,
    }
    if any(schema_payload.get(key) != value for key, value in expected.items()):
        return None
    caller_plugin_id = schema_payload.get("caller_plugin_id")
    operation_id = schema_payload.get("operation_id")
    if type(caller_plugin_id) is not str or not caller_plugin_id:
        return None
    if type(operation_id) is not str or not operation_id:
        return None
    binding = dict(schema_payload)
    binding["requester_user_id"] = validated.requester_user_id
    return binding


def _fetch_guard_request(identifier: str, *, for_update: bool) -> GuardRequest | None:
    """按主键读取 GuardRequest。"""
    row_uuid = _as_uuid(identifier)
    if row_uuid is None:
        return None
    queryset = GuardRequest.objects.filter(id=row_uuid, kind_id=DELEGATION_KIND_ID)
    if for_update:
        queryset = queryset.select_for_update()
    return queryset.first()


def _fetch_guard_confirmation(identifier: str, *, for_update: bool) -> GuardConfirmation | None:
    """按主键读取 GuardConfirmation。"""
    row_uuid = _as_uuid(identifier)
    if row_uuid is None:
        return None
    queryset = GuardConfirmation.objects.filter(id=row_uuid, kind_id=DELEGATION_KIND_ID)
    if for_update:
        queryset = queryset.select_for_update()
    return queryset.first()


def resolve_approved_delegation(
    execution_task_uuid: str,
    *,
    for_update: bool = False,
) -> dict[str, object] | None:
    """解析一条已通过的插件委托，返回兼容旧契约的绑定上下文。

    解析顺序：GuardRequest（approved/dispatched/succeeded）→
    GuardConfirmation（confirmed/dispatched/succeeded）。
    """
    identifier = str(execution_task_uuid or "").strip()
    if not identifier:
        return None

    request = _fetch_guard_request(identifier, for_update=for_update)
    if request is not None and request.status in _APPROVED_REQUEST_STATUSES:
        return _binding_from_guard_payload(
            request.payload,
            row_payload_hash=request.payload_hash,
        )

    confirmation = _fetch_guard_confirmation(identifier, for_update=for_update)
    if confirmation is not None and confirmation.status in _CONFIRMABLE_STATUSES:
        return _binding_from_guard_payload(
            confirmation.payload,
            row_payload_hash=confirmation.payload_hash,
        )
    return None


def _consumed_at(identifier: str, kind_id: str) -> datetime | None:
    """读取 Guard 行上的消费时间。"""
    row_uuid = _as_uuid(identifier)
    if row_uuid is None:
        return None
    request = GuardRequest.objects.filter(id=row_uuid, kind_id=kind_id).first()
    if request is not None:
        return _parse_consumed_at(request.result)
    confirmation = GuardConfirmation.objects.filter(id=row_uuid, kind_id=kind_id).first()
    return _parse_consumed_at(confirmation.result) if confirmation is not None else None


def _parse_consumed_at(result: object) -> datetime | None:
    """从 JSON result 中解析消费时间。"""
    if not isinstance(result, Mapping):
        return None
    value = result.get(_CONSUMED_KEY)
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return timezone.make_aware(parsed)
    return parsed


def delegation_consumed_at(execution_task_uuid: str) -> datetime | None:
    """返回委托被消费的时间；未消费返回 None。"""
    return _consumed_at(str(execution_task_uuid or "").strip(), DELEGATION_KIND_ID)


def _mark_consumed(identifier: str, kind_id: str) -> bool:
    """标记 Guard 行已消费，返回是否发生状态转移。"""
    row_uuid = _as_uuid(identifier)
    if row_uuid is None:
        return False
    moment = timezone.now()
    with transaction.atomic():
        request = (
            GuardRequest.objects.select_for_update()
            .filter(id=row_uuid, kind_id=kind_id)
            .first()
        )
        if request is not None:
            result = dict(request.result or {})
            if result.get(_CONSUMED_KEY):
                return False
            result[_CONSUMED_KEY] = moment.isoformat()
            request.result = result
            request.save(update_fields=["result", "updated_at"])
            return True
        confirmation = (
            GuardConfirmation.objects.select_for_update()
            .filter(id=row_uuid, kind_id=kind_id)
            .first()
        )
        if confirmation is not None:
            result = dict(confirmation.result or {})
            if result.get(_CONSUMED_KEY):
                return False
            result[_CONSUMED_KEY] = moment.isoformat()
            confirmation.result = result
            confirmation.save(update_fields=["result", "updated_at"])
            return True
        return False


def mark_delegation_consumed(execution_task_uuid: str) -> bool:
    """标记插件委托已消费；重复调用幂等返回 False。"""
    return _mark_consumed(str(execution_task_uuid or "").strip(), DELEGATION_KIND_ID)


@dataclass(frozen=True)
class DelegationSubmission:
    """一次委托发起结果。"""

    guard_id: str
    status: str
    outcome: Outcome
    approved: bool


def _existing_delegation(
    idempotency_key: str,
    requester_user_id: int,
) -> GuardRequest | GuardConfirmation | None:
    """按幂等键查找既有委托记录。"""
    request = GuardRequest.objects.filter(
        kind_id=DELEGATION_KIND_ID,
        idempotency_key=idempotency_key,
        requester_user_id=requester_user_id,
    ).first()
    if request is not None:
        return request
    return GuardConfirmation.objects.filter(
        kind_id=DELEGATION_KIND_ID,
        idempotency_key=idempotency_key,
        actor_user_id=requester_user_id,
    ).first()


def _ensure_approved_request(
    *,
    kind: GuardKindSpec,
    payload: Mapping[str, object],
    requester_user_id: int,
    risk: Risk,
    idempotency_key: str,
    summary: str,
) -> GuardRequest:
    """在 Guard 策略放行后落一条 approved 行，供后续统一解析。"""
    existing = GuardRequest.objects.filter(
        kind_id=kind.id,
        idempotency_key=idempotency_key,
        requester_user_id=requester_user_id,
    ).first()
    if existing is not None:
        return existing
    digest = compute_payload_hash(payload)
    stored_payload = normalized_payload(payload)
    moment = timezone.now()
    policy = resolve_policy(kind, risk, _DELEGATION_SCOPE)
    try:
        with transaction.atomic():
            request = GuardRequest.objects.create(
                kind_id=kind.id,
                requester_kind=ActorKind.USER.value,
                requester_user_id=requester_user_id,
                scope_kind=_DELEGATION_SCOPE.kind,
                scope_id=_DELEGATION_SCOPE.id,
                risk=int(risk),
                payload=stored_payload,
                payload_hash=digest,
                policy_snapshot=policy_to_dict(policy),
                backend_id="delegation",
                status=RequestStatus.APPROVED.value,
                summary=summary[:255],
                idempotency_key=idempotency_key,
                decided_at=moment,
                result={"approved_via": "policy_pass"},
            )
            GuardRequestRevision.objects.create(
                request=request,
                revision=1,
                payload=stored_payload,
                payload_hash=digest,
                submitted_at=moment,
                note="policy_pass",
            )
            return request
    except IntegrityError:
        return GuardRequest.objects.get(
            kind_id=kind.id,
            idempotency_key=idempotency_key,
            requester_user_id=requester_user_id,
        )


def submit_delegation(
    *,
    execution_task_uuid: str,
    plugin_id: str,
    hook: str,
    system_service: str,
    system_operation: str,
    payload_digest: str,
    requester_user_id: int,
    binding: Mapping[str, object],
    requires_step_up: bool = False,
    prior_approved: bool = False,
    idempotency_key: str = "",
) -> DelegationSubmission:
    """通过 Guard 发起（或复用）一条插件委托。

    ``prior_approved`` 表示宿主侧的 Agent 审批已经通过：此时先发一张
    一次性、精确指纹的预授权，再提交 Guard，使 ``submit`` 命中 PASS 并
    落 approved 行。插件侧或其他调用方不得使用该参数自动放行。
    """
    payload = {
        "execution_task_uuid": str(execution_task_uuid),
        "plugin_id": str(plugin_id),
        "kind": DELEGATION_SUBJECT_TYPE,
        "schema": DELEGATION_SCHEMA,
        "hook": str(hook),
        "system_service": str(system_service),
        "system_operation": str(system_operation),
        "payload_digest": str(payload_digest),
        "requester_user_id": int(requester_user_id),
        "schema_payload": dict(binding),
    }
    validated = _validated_delegation_payload(payload)
    key = str(idempotency_key or "").strip() or f"plugin-delegated:{validated.execution_task_uuid}"
    if len(key) > 191:
        raise ValueError("委托幂等键超过长度上限")
    digest = compute_payload_hash(payload)
    existing = _existing_delegation(key, validated.requester_user_id)
    if existing is not None:
        if existing.payload_hash != digest:
            raise DelegationConflictError("委托幂等键已绑定到不同的操作内容")
        approved = existing.status in (
            _APPROVED_REQUEST_STATUSES | _CONFIRMABLE_STATUSES
        )
        return DelegationSubmission(
            guard_id=str(existing.id),
            status=str(existing.status),
            outcome=Outcome.PASS if approved else Outcome.CONFIRM,
            approved=approved,
        )

    kind = build_plugin_delegated_execute_kind()
    risk = Risk.CRITICAL if requires_step_up else Risk.HIGH
    summary = f"插件委托：{validated.plugin_id} {validated.system_service}.{validated.system_operation}"[:160]
    entry = GuardEntry(delegation_guard_registry())
    declared_risk = Risk.CRITICAL if requires_step_up else None
    try:
        with transaction.atomic():
            if prior_approved:
                grants.issue_grant(
                    kind_id=kind.id,
                    scope=_DELEGATION_SCOPE,
                    grantee_user_id=validated.requester_user_id,
                    lifetime=GrantLifetime.ONCE.value,
                    max_risk=risk,
                    issued_by=validated.requester_user_id,
                    issued_via="agent_tool_approval",
                    match_fingerprint=grants.grant_fingerprint(kind, payload),
                )
            result = entry.submit(
                GuardIntent(
                    kind_id=kind.id,
                    payload=payload,
                    scope=_DELEGATION_SCOPE,
                    declared_risk=declared_risk,
                    reason="插件委托执行",
                    idempotency_key=key,
                ),
                GuardActor(kind=ActorKind.USER, user_id=validated.requester_user_id),
                idempotency_key=key,
            )
            if result.outcome == Outcome.PASS:
                request = _ensure_approved_request(
                    kind=kind,
                    payload=payload,
                    requester_user_id=validated.requester_user_id,
                    risk=risk,
                    idempotency_key=key,
                    summary=summary,
                )
                return DelegationSubmission(
                    guard_id=str(request.id),
                    status=request.status,
                    outcome=result.outcome,
                    approved=True,
                )
    except GuardDenied as exc:
        raise DelegationConflictError(str(exc)) from exc
    return DelegationSubmission(
        guard_id=result.guard_id,
        status=result.status,
        outcome=result.outcome,
        approved=False,
    )


def _public_status(status: str) -> str:
    """把 Guard 状态映射为插件审批的公开状态。"""
    if status in {"pass", "approved", "confirmed", "dispatched", "succeeded"}:
        return "approved"
    if status in {
        "rejected",
        "withdrawn",
        "cancelled",
        "invalidated",
        "expired",
        "failed",
        "errored",
    }:
        return "denied"
    return "pending"


_RISK_NAMES = {
    "none": Risk.NONE,
    "low": Risk.LOW,
    "medium": Risk.MEDIUM,
    "high": Risk.HIGH,
    "critical": Risk.CRITICAL,
}


def _parse_risk(value: object) -> Risk:
    """把风险名称或数值解析为 Guard 风险等级。"""
    if isinstance(value, Risk):
        return value
    if isinstance(value, str) and value.strip().lower() in _RISK_NAMES:
        return _RISK_NAMES[value.strip().lower()]
    return Risk.parse(value)


def _plugin_business_kind(owner_plugin_id: str, kind: str) -> GuardKindSpec:
    """解析插件自有 Guard 类型；未声明或跨命名空间时失败关闭。"""
    owner = str(owner_plugin_id or "").strip()
    short_name = str(kind or "").strip()
    if not owner or not short_name:
        raise PluginValidationError("插件业务审批必须声明 Guard 类型")
    if "/" in short_name or short_name.startswith("plugin:"):
        raise PluginValidationError("插件业务审批只能使用本插件短名")
    kind_id = f"plugin:{owner}/{short_name}"
    try:
        spec = default_guard_registry().get_kind(kind_id)
    except GuardRegistryError as exc:
        raise PluginValidationError(str(exc)) from exc
    if spec.owner != owner:
        raise PluginPermissionError("Guard 类型不属于当前插件")
    return spec


def request_plugin_operation_approval(
    *,
    owner_plugin_id: str,
    requester_user_id: int,
    operation: str,
    resource_id: str,
    reason: str,
    context: Mapping[str, object],
    idempotency_token: str,
    kind: str,
    risk: str = "medium",
) -> dict[str, object]:
    """按插件自有 Guard 类型发起业务审批，返回 Guard 记录标识。"""
    kind_spec = _plugin_business_kind(owner_plugin_id, kind)
    risk_value = _parse_risk(risk)
    canonical = canonical_hook_payload(context)
    payload = {
        "operation": str(operation),
        "resource_id": str(resource_id),
        "owner_plugin_id": str(owner_plugin_id),
        "requester_user_id": int(requester_user_id),
        "idempotency_token": str(idempotency_token or ""),
        "payload_digest": hashlib.sha256(canonical.encode("utf-8")).hexdigest(),
        "context": json.loads(canonical),
    }
    PluginBusinessApprovalPayload(**payload)
    token = str(idempotency_token or "").strip() or uuid.uuid4().hex
    # 客户端未提供幂等令牌时由宿主生成；必须回写进 payload 并参与哈希，
    # 执行器回放（re-enter 业务入口）依赖 payload 中的令牌命中同一审批行，
    # 否则回放会派生新的 pending 审批，审批后执行永远失败。
    payload["idempotency_token"] = token
    key = "plugin-approval:" + hashlib.sha256(
        f"{payload['owner_plugin_id']}:{token}".encode("utf-8")
    ).hexdigest()
    digest = compute_payload_hash(payload)
    existing = GuardRequest.objects.filter(
        kind_id=kind_spec.id,
        idempotency_key=key,
        requester_user_id=int(requester_user_id),
    ).first()
    if existing is None:
        existing = GuardConfirmation.objects.filter(
            kind_id=kind_spec.id,
            idempotency_key=key,
            actor_user_id=int(requester_user_id),
        ).first()
    if existing is not None:
        if existing.payload_hash != digest:
            raise PluginConflictError("审批幂等键已绑定到不同的操作内容")
        source_status = _effective_source_status(existing)
        status = _public_status_for_row(existing, source_status=source_status)
        return {
            "approval_id": str(existing.id),
            "status": status,
            "decision": status,
            "source_status": source_status,
            "resolution_note": "",
        }

    entry = GuardEntry(delegation_guard_registry())
    if int(requester_user_id) > 0:
        actor = GuardActor(kind=ActorKind.USER, user_id=int(requester_user_id))
    else:
        actor = GuardActor(
            kind=ActorKind.PLUGIN_WORKER,
            user_id=None,
            automation_ref=f"plugin:{owner_plugin_id}/worker",
        )
    try:
        result = entry.submit(
            GuardIntent(
                kind_id=kind_spec.id,
                payload=payload,
                scope=_DELEGATION_SCOPE,
                declared_risk=risk_value,
                reason=str(reason or operation),
                idempotency_key=key,
            ),
            actor,
            idempotency_key=key,
        )
    except GuardDenied as exc:
        raise PluginConflictError(str(exc)) from exc
    if result.outcome == Outcome.PASS:
        request = _ensure_approved_request(
            kind=kind_spec,
            payload=payload,
            requester_user_id=int(requester_user_id),
            risk=risk_value,
            idempotency_key=key,
            summary=f"插件操作审批：{operation}"[:160],
        )
        return {
            "approval_id": str(request.id),
            "status": "approved",
            "decision": "approved",
            "resolution_note": "",
        }
    public = _public_status(result.status)
    return {
        "approval_id": result.guard_id,
        "status": public,
        "decision": public,
        "source_status": result.status,
        "resolution_note": "",
    }


def _effective_source_status(row: GuardRequest | GuardConfirmation) -> str:
    """对过期且尚未确认的挑战返回真实终态，不以读取动作改写数据库。"""
    if (
        isinstance(row, GuardConfirmation)
        and row.status == "challenged"
        and row.receipt_consumed_at is None
        and row.challenge_expires_at is not None
        and row.challenge_expires_at <= timezone.now()
    ):
        return "expired"
    return str(row.status)


def _public_status_for_row(
    row: GuardRequest | GuardConfirmation, *, source_status: str | None = None,
) -> str:
    """把 Guard 行状态映射为插件公开状态；冷静期内的确认仍为 pending。"""
    public = _public_status(source_status if source_status is not None else _effective_source_status(row))
    if (
        isinstance(row, GuardConfirmation)
        and row.status == "confirmed"
        and row.cooldown_until is not None
        and row.cooldown_until > timezone.now()
    ):
        return "pending"
    return public


def _guard_approval_payload(row: object) -> Mapping[str, object] | None:
    """读取插件业务审批行上的 payload。"""
    payload = row.payload
    return payload if isinstance(payload, Mapping) else None


def _owned_guard_row(
    approval_id: str,
    owner_plugin_id: str,
):
    """按插件命名空间读取 Guard 业务审批行；跨插件访问失败关闭。"""
    row_uuid = _as_uuid(approval_id)
    owner = str(owner_plugin_id or "").strip()
    if row_uuid is None or not owner:
        raise PluginValidationError("审批标识非法")
    prefix = f"plugin:{owner}/"
    request = GuardRequest.objects.filter(id=row_uuid).first()
    if request is not None:
        if not str(request.kind_id).startswith(prefix):
            raise PluginPermissionError("审批不属于当前插件")
        return request
    confirmation = GuardConfirmation.objects.filter(id=row_uuid).first()
    if confirmation is not None:
        if not str(confirmation.kind_id).startswith(prefix):
            raise PluginPermissionError("审批不属于当前插件")
        return confirmation
    return None


def _assert_approval_read_access(
    row: GuardRequest | GuardConfirmation,
    *,
    owner_plugin_id: str,
    requester_user_id: int | None,
    actor_user_id: int | None,
    worker_plugin_id: str,
    any_requester: bool,
) -> None:
    """校验插件读取审批行的身份：请求者、后台插件自身或可见审批人。"""
    if requester_user_id is not None:
        row_requester = (
            row.requester_user_id
            if isinstance(row, GuardRequest)
            else row.actor_user_id
        )
        if row_requester != int(requester_user_id):
            raise PluginPermissionError("审批请求者不匹配")
        return
    if worker_plugin_id:
        if str(worker_plugin_id) != str(owner_plugin_id):
            raise PluginPermissionError("审批不属于当前插件")
        if isinstance(row, GuardRequest):
            if (
                row.requester_kind == ActorKind.PLUGIN_WORKER.value
                and row.requester_automation_ref == f"plugin:{owner_plugin_id}/worker"
            ):
                return
            if row.requester_user_id == 0:
                return
        elif (
            row.actor_kind == ActorKind.PLUGIN_WORKER.value
            and row.actor_automation_ref == f"plugin:{owner_plugin_id}/worker"
        ):
            return
        raise PluginPermissionError("后台插件无权读取该审批")
    if any_requester:
        if actor_user_id is None:
            raise PluginPermissionError("读取他人审批需要最终用户身份")
        from src.apps.core.guard.approval.resolver import can_view_request

        if isinstance(row, GuardRequest):
            if can_view_request(
                int(actor_user_id), row, default_guard_registry(),
            ):
                return
        elif int(actor_user_id) in {
            int(row.owner_user_id or 0),
            int(row.actor_user_id or 0),
        }:
            return
        raise PluginPermissionError("无权读取该审批")
    raise PluginPermissionError("审批读取需要调用者身份")


def get_plugin_operation_decision(
    *,
    approval_id: str,
    owner_plugin_id: str = "",
    requester_user_id: int | None = None,
    actor_user_id: int | None = None,
    worker_plugin_id: str = "",
    any_requester: bool = False,
) -> dict[str, object]:
    """查询插件自有业务审批状态。"""
    row = _owned_guard_row(approval_id, owner_plugin_id)
    if row is None:
        return {
            "approval_id": str(approval_id),
            "status": "unavailable",
            "decision": "unavailable",
            "reason": "审批请求不存在",
        }
    payload = _guard_approval_payload(row)
    if payload is None or compute_payload_hash(payload) != row.payload_hash:
        raise PluginPermissionError("审批绑定已损坏")
    if str(payload.get("owner_plugin_id") or "") != str(owner_plugin_id or ""):
        raise PluginPermissionError("审批不属于当前插件")
    _assert_approval_read_access(
        row,
        owner_plugin_id=str(owner_plugin_id or ""),
        requester_user_id=requester_user_id,
        actor_user_id=actor_user_id,
        worker_plugin_id=worker_plugin_id,
        any_requester=any_requester,
    )

    if isinstance(row, GuardRequest):
        source_status = _effective_source_status(row)
        public = _public_status_for_row(row, source_status=source_status)
        approved_vote = (
            GuardVote.objects.filter(stage__request=row, decision="approve")
            .order_by("-created_at")
            .first()
        )
        return {
            "approval_id": str(row.id),
            "status": public,
            "decision": public,
            "source_status": source_status,
            "resolution_note": str(row.invalidation_reason or ""),
            "resolved_by_user_id": int(approved_vote.user_id) if approved_vote else 0,
            "requester_user_id": int(row.requester_user_id or 0),
            "operation": str(payload.get("operation") or ""),
            "resource_id": str(payload.get("resource_id") or ""),
            "pending_context": dict(payload.get("context") or {}),
        }

    return _confirmation_receipt(row, payload)


def _confirmation_receipt(
    row: GuardConfirmation, payload: Mapping[str, object],
) -> dict[str, object]:
    """仅序列化当前调用已校验的确认记录。"""
    source_status = _effective_source_status(row)
    public = _public_status_for_row(row, source_status=source_status)
    return {
        "approval_id": str(row.id),
        "status": public,
        "decision": public,
        "source_status": source_status,
        "resolution_note": "",
        "resolved_by_user_id": (
            int(row.actor_user_id or 0) if public == "approved" else 0
        ),
        "requester_user_id": int(row.actor_user_id or 0),
        "operation": str(payload.get("operation") or ""),
        "resource_id": str(payload.get("resource_id") or ""),
        "pending_context": dict(payload.get("context") or {}),
    }


def _verify_step_up(
    user_id: int,
    token: str,
    method: str,
) -> str:
    """按宿主事实校验二次验证码，返回已使用的方法。"""
    if not token:
        raise PluginPermissionError("该审批需要二次验证")
    from src.apps.auth.services.two_factor import verify_two_factor
    from src.apps.user_manager.models import User

    user = User.objects.filter(id=int(user_id), disable=False).first()
    if user is None or not verify_two_factor(
        user,
        str(token),
        purpose="plugin_business_approval",
        method=str(method or "totp"),
        strict=True,
    ):
        raise PluginPermissionError("二次验证失败")
    return str(method or "totp")


def decide_plugin_operation_approval(
    *,
    approval_id: str,
    owner_plugin_id: str,
    user_id: int,
    approved: bool,
    note: str = "",
    step_up_token: str = "",
    step_up_method: str = "",
) -> dict[str, object]:
    """以当前最终用户身份批准或拒绝一条插件业务审批。"""
    row = _owned_guard_row(approval_id, owner_plugin_id)
    if row is None:
        return {
            "approval_id": str(approval_id),
            "status": "unavailable",
            "decision": "unavailable",
            "reason": "审批请求不存在",
        }
    payload = _guard_approval_payload(row)
    if payload is None or compute_payload_hash(payload) != row.payload_hash:
        raise PluginPermissionError("审批绑定已损坏")
    if str(payload.get("owner_plugin_id") or "") != str(owner_plugin_id or ""):
        raise PluginPermissionError("审批不属于当前插件")

    if isinstance(row, GuardRequest):
        row.refresh_from_db(fields=["status", "decided_at"])
        if row.status in TERMINAL_REQUEST_STATUSES or row.status in {
            RequestStatus.APPROVED.value,
            RequestStatus.DISPATCHED.value,
            RequestStatus.SUCCEEDED.value,
        }:
            return get_plugin_operation_decision(
                approval_id=str(row.id),
                owner_plugin_id=owner_plugin_id,
                actor_user_id=int(user_id),
                any_requester=True,
            )
        step_up_required = bool(row.policy_snapshot.get("step_up_required"))
        step_up_verified = (
            _verify_step_up(user_id, step_up_token, step_up_method)
            if step_up_required
            else ""
        )
        from src.apps.core.guard.approval.service import vote

        try:
            voted = vote(
                str(row.id),
                user_id=int(user_id),
                decision="approve" if approved else "reject",
                note=str(note or ""),
                step_up_method=step_up_verified,
            )
        except GuardDenied as exc:
            raise PluginPermissionError(str(exc)) from exc
        public_status = _public_status(str(voted.get("status") or row.status))
        return {
            "approval_id": str(row.id),
            "status": public_status,
            "decision": public_status,
            "resolution_note": "",
            "resolved_by_user_id": int(user_id) if approved else 0,
            "requester_user_id": int(row.requester_user_id or 0),
            "operation": str(payload.get("operation") or ""),
            "resource_id": str(payload.get("resource_id") or ""),
            "pending_context": dict(payload.get("context") or {}),
        }

    confirmation = row
    if confirmation.status in _CONFIRMABLE_STATUSES:
        return get_plugin_operation_decision(
            approval_id=str(confirmation.id),
            owner_plugin_id=owner_plugin_id,
            actor_user_id=int(user_id),
            any_requester=True,
        )
    if confirmation.status not in {"challenged", "confirmed"}:
        return {
            "approval_id": str(confirmation.id),
            "status": "denied",
            "decision": "denied",
            "resolution_note": "",
        }
    from src.apps.core.guard.presentation import confirmation_phrase

    entry = GuardEntry(delegation_guard_registry())
    try:
        if approved:
            step_up_method_used = (
                _verify_step_up(user_id, step_up_token, step_up_method)
                if confirmation.step_up_required
                else ""
            )
            kind = entry.registry.get_kind(confirmation.kind_id)
            entry.confirm(
                str(confirmation.id),
                actor_user_id=int(user_id),
                phrase=confirmation_phrase(kind, confirmation.payload),
                step_up_method=step_up_method_used,
                confirmed_via="plugin_business_approval",
            )
        else:
            entry.cancel_confirmation(
                str(confirmation.id),
                actor_user_id=int(user_id),
            )
    except GuardDenied as exc:
        raise PluginPermissionError(str(exc)) from exc
    # GuardEntry 已校验本次操作人；仅刷新本条确认的状态，不扩大查询可见范围。
    confirmation.refresh_from_db(fields=["status", "cooldown_until"])
    return _confirmation_receipt(confirmation, payload)


__all__ = [
    "DELEGATION_KIND_ID",
    "DELEGATION_SCHEMA",
    "DELEGATION_SUBJECT_TYPE",
    "DelegationConflictError",
    "DelegationSubmission",
    "PluginBusinessApprovalPayload",
    "PluginDelegatedExecuteGuard",
    "PluginDelegatedExecutePayload",
    "build_plugin_delegated_execute_kind",
    "decide_plugin_operation_approval",
    "delegation_consumed_at",
    "delegation_guard_registry",
    "get_plugin_operation_decision",
    "mark_delegation_consumed",
    "request_plugin_operation_approval",
    "resolve_approved_delegation",
    "submit_delegation",
]
