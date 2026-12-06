"""Host-owned approval delegation exposed as one typed plugin system service.

request/decide/bind 全部委托 Guard 的 ``plugin.delegated.execute`` 类型；
旧审批表已由 P6 数据迁移转入 Guard 并删除，不再读取。
"""
from __future__ import annotations

import hashlib
import json
from uuid import UUID

from src.apps.core.guard.models import GuardConfirmation, GuardRequest
from src.apps.core.guard.presentation import confirmation_phrase
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.core.plugin_services import (
    PluginInvocationIdentity,
    SystemOperationSpec,
    SystemServiceSpec,
)
from src.apps.plugin.core.invocation import (
    ApprovedExecutionBinding,
    reset_current_approved_execution,
    set_current_approved_execution,
)
from src.apps.plugin.guard_delegation import (
    DELEGATION_KIND_ID,
    DELEGATION_SCHEMA,
    DELEGATION_SUBJECT_TYPE,
    DelegationConflictError,
    PluginDelegatedExecutePayload,
    delegation_guard_registry,
    resolve_approved_delegation,
    submit_delegation,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginPermissionError,
    PluginValidationError,
)
from src.plugin_sdk.system.approval_execution import (
    ApprovalExecutionBindRequest,
    ApprovalExecutionDecision,
    ApprovalExecutionDecisionRequest,
    ApprovalExecutionRequest,
    ApprovedExecutionScope,
)


_APPROVED_STATUSES = frozenset(
    {"approved", "confirmed", "dispatched", "succeeded"}
)
_REJECTED_STATUSES = frozenset(
    {"rejected", "withdrawn", "cancelled", "invalidated", "expired", "failed", "errored"}
)


def _execution_task_uuid(identity: PluginInvocationIdentity, request: ApprovalExecutionRequest) -> str:
    """按调用身份与工具调用生成稳定的委托标识。"""
    values = (
        identity.caller_plugin_id,
        str(identity.final_user_id),
        request.run_id,
        request.tool_call_id,
    )
    framed = "".join(f"{len(value.encode('utf-8'))}:{value}" for value in values)
    return hashlib.sha256(framed.encode("utf-8")).hexdigest()


def _request_context(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionRequest,
) -> dict[str, object]:
    """构造兼容旧契约的绑定上下文。"""
    try:
        payload = json.loads(request.hook_payload_json)
    except json.JSONDecodeError as exc:
        raise PluginValidationError("审批 Hook payload 无效") from exc
    if (
        not isinstance(payload, dict)
        or set(payload) != {"operation_id", "args"}
        or payload.get("operation_id") != request.operation_id
        or not isinstance(payload.get("args"), dict)
    ):
        raise PluginValidationError("审批 Hook payload 契约无效")
    if identity.final_user_id is None or type(identity.final_user_id) is not int or identity.final_user_id <= 0:
        raise PluginPermissionError("审批请求缺少最终用户身份")
    return {
        "schema": DELEGATION_SCHEMA,
        "kind": DELEGATION_SUBJECT_TYPE,
        "caller_plugin_id": identity.caller_plugin_id,
        "final_user_id": identity.final_user_id,
        "run_id": request.run_id,
        "tool_call_id": request.tool_call_id,
        "tool_name": request.tool_name,
        "target_plugin_id": request.target_plugin_id,
        "hook_name": request.hook_name,
        "operation_id": request.operation_id,
        "hook_payload_digest": hashlib.sha256(
            request.hook_payload_json.encode("utf-8")
        ).hexdigest(),
        "system_service": request.system_service,
        "system_operation": request.system_operation,
        "requires_step_up": request.requires_step_up,
        "execution_task_uuid": _execution_task_uuid(identity, request),
    }


def _decision(approval_id: str, status: str, *, step_up_verified: bool = False) -> ApprovalExecutionDecision:
    """把 Guard 状态映射为插件可用的决策结果。"""
    if status in _APPROVED_STATUSES:
        public = "approved"
    elif status in _REJECTED_STATUSES:
        public = "rejected"
    else:
        public = "pending"
    return ApprovalExecutionDecision(
        approval_id=approval_id,
        status=public,
        step_up_verified=step_up_verified,
    )


def _row_payload(
    row: GuardRequest | GuardConfirmation,
) -> tuple[PluginDelegatedExecutePayload, dict[str, object]]:
    """校验 Guard 行 payload 并返回冻结对象与绑定上下文。"""
    try:
        validated = PluginDelegatedExecutePayload(**dict(row.payload))
    except (TypeError, ValueError) as exc:
        raise PluginPermissionError("审批绑定已损坏") from exc
    schema_payload = validated.schema_payload
    if not isinstance(schema_payload, dict):
        raise PluginPermissionError("审批绑定已损坏")
    return validated, schema_payload


def _validate_owner(
    identity: PluginInvocationIdentity,
    row: GuardRequest | GuardConfirmation,
) -> dict[str, object]:
    """校验 Guard 记录属于当前插件调用，并返回绑定上下文。"""
    if row.kind_id != DELEGATION_KIND_ID:
        raise PluginPermissionError("审批请求不属于当前插件调用")
    validated, binding = _row_payload(row)
    requester_id = (
        row.requester_user_id
        if isinstance(row, GuardRequest)
        else row.actor_user_id
    )
    if (
        validated.schema != DELEGATION_SCHEMA
        or validated.kind != DELEGATION_SUBJECT_TYPE
        or binding.get("schema") != DELEGATION_SCHEMA
        or binding.get("kind") != DELEGATION_SUBJECT_TYPE
        or binding.get("caller_plugin_id") != identity.caller_plugin_id
        or binding.get("final_user_id") != identity.final_user_id
        or requester_id != identity.final_user_id
        or binding.get("execution_task_uuid") != validated.execution_task_uuid
    ):
        raise PluginPermissionError("审批请求不属于当前插件调用")
    return binding


def _load_guard_row(approval_id: str) -> GuardRequest | GuardConfirmation | None:
    """按标识读取 Guard 审批或确认行。"""
    try:
        row_uuid = UUID(str(approval_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise PluginValidationError("审批标识非法") from exc
    request = GuardRequest.objects.filter(id=row_uuid).first()
    if request is not None:
        return request
    return GuardConfirmation.objects.filter(id=row_uuid).first()


def _verify_step_up(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionDecisionRequest,
    *,
    required: bool,
) -> tuple[bool, str]:
    """按宿主事实校验二次验证，不使用插件自报布尔值。"""
    if not required:
        return False, ""
    if not request.two_factor_code:
        raise PluginPermissionError("二次验证校验失败")
    from src.apps.auth.services.two_factor import verify_two_factor
    from src.apps.user_manager.util.userUtils import get_user_by_id

    user = get_user_by_id(int(identity.final_user_id or 0))
    verified = bool(user) and verify_two_factor(
        user,
        request.two_factor_code,
        purpose="agent_approval",
        method=request.two_factor_method,
        force_required=True,
    )
    if not verified:
        raise PluginPermissionError("二次验证校验失败")
    return True, request.two_factor_method or "totp"


def request_execution(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionRequest,
) -> ApprovalExecutionDecision:
    """发起一条待最终用户确认/审批的插件委托。"""
    context = _request_context(identity, request)
    execution_task_uuid = str(context["execution_task_uuid"])
    try:
        submission = submit_delegation(
            execution_task_uuid=execution_task_uuid,
            plugin_id=request.target_plugin_id,
            hook=request.hook_name,
            system_service=request.system_service,
            system_operation=request.system_operation,
            payload_digest=str(context["hook_payload_digest"]),
            requester_user_id=int(identity.final_user_id or 0),
            binding=context,
            requires_step_up=request.requires_step_up,
            prior_approved=False,
            idempotency_key=f"plugin-approval:{execution_task_uuid}",
        )
    except DelegationConflictError as exc:
        raise PluginConflictError(str(exc)) from exc
    return _decision(submission.guard_id, submission.status)


def decide_execution(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionDecisionRequest,
) -> ApprovalExecutionDecision:
    """以最终用户身份批准/拒绝 Guard 委托。"""
    row = _load_guard_row(request.approval_id)
    if row is None:
        raise PluginValidationError("审批请求不存在")
    binding = _validate_owner(identity, row)
    requires_step_up = bool(binding.get("requires_step_up"))

    if isinstance(row, GuardRequest):
        if row.status in _APPROVED_STATUSES or row.status in _REJECTED_STATUSES:
            return _decision(str(row.id), row.status)
        step_up_verified = False
        step_up_method = ""
        if request.approved:
            step_up_verified, step_up_method = _verify_step_up(
                identity,
                request,
                required=requires_step_up,
            )
            from src.apps.core.guard.approval.service import vote

            vote(
                str(row.id),
                user_id=int(identity.final_user_id or 0),
                decision="approve",
                step_up_method=step_up_method,
            )
        else:
            from src.apps.core.guard.approval.service import withdraw

            withdraw(str(row.id), user_id=int(identity.final_user_id or 0))
        refreshed = GuardRequest.objects.get(id=row.id)
        return _decision(
            str(refreshed.id),
            refreshed.status,
            step_up_verified=step_up_verified,
        )

    if row.status in _APPROVED_STATUSES or row.status in _REJECTED_STATUSES:
        return _decision(str(row.id), row.status)
    step_up_verified = False
    step_up_method = ""
    if request.approved:
        step_up_verified, step_up_method = _verify_step_up(
            identity,
            request,
            required=bool(requires_step_up or row.step_up_required),
        )
        entry = GuardEntry(delegation_guard_registry())
        kind = entry.registry.get_kind(DELEGATION_KIND_ID)
        entry.confirm(
            str(row.id),
            actor_user_id=int(identity.final_user_id or 0),
            phrase=confirmation_phrase(kind, row.payload),
            step_up_method=step_up_method,
            confirmed_via="plugin_api",
        )
    else:
        GuardEntry(delegation_guard_registry()).cancel_confirmation(
            str(row.id),
            actor_user_id=int(identity.final_user_id or 0),
        )
    refreshed = GuardConfirmation.objects.get(id=row.id)
    return _decision(
        str(refreshed.id),
        refreshed.status,
        step_up_verified=step_up_verified,
    )


def _approved_binding(identity: PluginInvocationIdentity, approval_id: str) -> ApprovedExecutionBinding:
    """解析并校验已通过的委托绑定。"""
    binding = resolve_approved_delegation(approval_id)
    if binding is None:
        raise PluginPermissionError("审批请求尚未通过")
    if (
        binding.get("schema") != DELEGATION_SCHEMA
        or binding.get("kind") != DELEGATION_SUBJECT_TYPE
        or binding.get("caller_plugin_id") != identity.caller_plugin_id
        or binding.get("final_user_id") != identity.final_user_id
        or binding.get("target_plugin_id") is None
        or type(binding.get("operation_id")) is not str
        or type(binding.get("hook_payload_digest")) is not str
        or type(binding.get("execution_task_uuid")) is not str
    ):
        raise PluginPermissionError("审批请求不属于当前插件调用")
    return ApprovedExecutionBinding(
        approval_id=str(approval_id),
        caller_plugin_id=str(binding["caller_plugin_id"]),
        final_user_id=int(binding["final_user_id"]),
        target_plugin_id=str(binding["target_plugin_id"]),
        hook_name=str(binding["hook_name"]),
        operation_id=str(binding["operation_id"]),
        hook_payload_digest=str(binding["hook_payload_digest"]),
        system_service=str(binding["system_service"]),
        system_operation=str(binding["system_operation"]),
        execution_task_uuid=str(binding["execution_task_uuid"]),
    )


def bind_execution(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionBindRequest,
) -> ApprovedExecutionScope:
    """校验 Guard 状态后把批准绑定注入执行上下文。"""
    # Validate now and again on enter so a decision/expiry race fails closed.
    _approved_binding(identity, request.approval_id)
    return ApprovedExecutionScope(
        lambda: set_current_approved_execution(_approved_binding(identity, request.approval_id)),
        reset_current_approved_execution,
    )


APPROVAL_EXECUTION_PLUGIN_SERVICE = SystemServiceSpec(
    name="approval_execution",
    operations=(
        SystemOperationSpec(
            name="execution.request",
            request_type=ApprovalExecutionRequest,
            response_type=ApprovalExecutionDecision,
            handler=request_execution,
            effect="write",
            audit="write",
            max_calls=20,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="execution.decide",
            request_type=ApprovalExecutionDecisionRequest,
            response_type=ApprovalExecutionDecision,
            handler=decide_execution,
            effect="write",
            audit="write",
            max_calls=20,
            window_seconds=60,
        ),
        SystemOperationSpec(
            name="execution.bind",
            request_type=ApprovalExecutionBindRequest,
            response_type=ApprovedExecutionScope,
            handler=bind_execution,
            effect="read",
            audit="sensitive_read",
            max_calls=20,
            window_seconds=60,
        ),
    ),
)


__all__ = ["APPROVAL_EXECUTION_PLUGIN_SERVICE"]
