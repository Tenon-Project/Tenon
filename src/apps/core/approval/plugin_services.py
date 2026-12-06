"""Host-owned approval delegation exposed as one typed plugin system service."""

from __future__ import annotations

import hashlib
import json

from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus, DangerLevel
from src.apps.core.approval.services.approval_service import ApprovalService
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
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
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


_SCHEMA = 1
_SUBJECT_TYPE = "plugin_delegated_operation"


def _execution_task_uuid(identity: PluginInvocationIdentity, request: ApprovalExecutionRequest) -> str:
    values = (
        identity.caller_plugin_id,
        str(identity.final_user_id),
        request.run_id,
        request.tool_call_id,
    )
    framed = "".join(f"{len(value.encode('utf-8'))}:{value}" for value in values)
    return hashlib.sha256(framed.encode("utf-8")).hexdigest()


def _request_context(identity: PluginInvocationIdentity, request: ApprovalExecutionRequest) -> dict[str, object]:
    try:
        payload = json.loads(request.hook_payload_json)
    except json.JSONDecodeError as exc:  # DTO validation should already prevent this.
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
        "schema": _SCHEMA,
        "kind": _SUBJECT_TYPE,
        "caller_plugin_id": identity.caller_plugin_id,
        "final_user_id": identity.final_user_id,
        "run_id": request.run_id,
        "tool_call_id": request.tool_call_id,
        "tool_name": request.tool_name,
        "target_plugin_id": request.target_plugin_id,
        "hook_name": request.hook_name,
        "operation_id": request.operation_id,
        "hook_payload_digest": hashlib.sha256(request.hook_payload_json.encode("utf-8")).hexdigest(),
        "system_service": request.system_service,
        "system_operation": request.system_operation,
        "requires_step_up": request.requires_step_up,
        "execution_task_uuid": _execution_task_uuid(identity, request),
    }


def _decode_context(request: ApprovalRequest) -> dict[str, object]:
    try:
        value = json.loads(request.pending_context or "{}")
    except json.JSONDecodeError as exc:
        raise PluginPermissionError("审批绑定已损坏") from exc
    if not isinstance(value, dict):
        raise PluginPermissionError("审批绑定已损坏")
    return value


def _load_request(approval_id: str) -> ApprovalRequest:
    request = ApprovalRequest.objects.filter(uuid=approval_id).first()
    if request is None:
        raise PluginNotFoundError("审批请求不存在")
    return request


def _validate_owner(identity: PluginInvocationIdentity, request: ApprovalRequest) -> dict[str, object]:
    context = _decode_context(request)
    if (
        request.subject_type != _SUBJECT_TYPE
        or context.get("schema") != _SCHEMA
        or context.get("kind") != _SUBJECT_TYPE
        or context.get("caller_plugin_id") != identity.caller_plugin_id
        or context.get("final_user_id") != identity.final_user_id
        or request.requester_id != identity.final_user_id
        or context.get("execution_task_uuid") != request.execution_task_uuid
    ):
        raise PluginPermissionError("审批请求不属于当前插件调用")
    return context


def _decision(request: ApprovalRequest, *, step_up_verified: bool = False) -> ApprovalExecutionDecision:
    return ApprovalExecutionDecision(
        approval_id=str(request.uuid),
        status=str(request.status),
        step_up_verified=step_up_verified,
    )


def request_execution(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionRequest,
) -> ApprovalExecutionDecision:
    expected_context = _request_context(identity, request)
    execution_task_uuid = str(expected_context["execution_task_uuid"])
    result = ApprovalService().create_request(
        requester_id=int(identity.final_user_id),
        subject_type=_SUBJECT_TYPE,
        subject_id=f"{request.run_id}:{request.tool_call_id}",
        reason="插件操作需要最终用户确认",
        danger_level=DangerLevel.CRITICAL if request.requires_step_up else DangerLevel.HIGH,
        detection_source="plugin_declared_operation",
        pending_context=expected_context,
        execution_task_uuid=execution_task_uuid,
        required_reviewers=1,
        self_approval_allowed=True,
        requires_step_up=request.requires_step_up,
        allow_solo_owner=False,
        auto_approve=False,
    )
    stored = _load_request(str(result["uuid"]))
    if _validate_owner(identity, stored) != expected_context:
        raise PluginConflictError("同一工具调用的审批绑定已变化")
    return _decision(stored)


def decide_execution(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionDecisionRequest,
) -> ApprovalExecutionDecision:
    stored = _load_request(request.approval_id)
    _validate_owner(identity, stored)
    if request.approved:
        step_up_verified = False
        if stored.requires_step_up:
            from src.apps.auth.services.two_factor import verify_two_factor
            from src.apps.user_manager.util.userUtils import get_user_by_id

            user = get_user_by_id(int(identity.final_user_id or 0))
            step_up_verified = bool(user) and verify_two_factor(
                user,
                request.two_factor_code,
                purpose="agent_approval",
                method=request.two_factor_method,
                force_required=True,
            )
            if not step_up_verified:
                raise PluginPermissionError("二次验证校验失败")
        ApprovalService().approve(
            request.approval_id,
            reviewer_id=int(identity.final_user_id),
            step_up_verified=step_up_verified,
        )
    else:
        ApprovalService().reject(request.approval_id, reviewer_id=int(identity.final_user_id))
        step_up_verified = False
    return _decision(_load_request(request.approval_id), step_up_verified=step_up_verified)


def _approved_binding(identity: PluginInvocationIdentity, approval_id: str) -> ApprovedExecutionBinding:
    request = _load_request(approval_id)
    context = _validate_owner(identity, request)
    if request.status != ApprovalStatus.APPROVED:
        raise PluginPermissionError("审批请求尚未通过")
    return ApprovedExecutionBinding(
        approval_id=str(request.uuid),
        caller_plugin_id=str(context["caller_plugin_id"]),
        final_user_id=int(context["final_user_id"]),
        target_plugin_id=str(context["target_plugin_id"]),
        hook_name=str(context["hook_name"]),
        operation_id=str(context["operation_id"]),
        hook_payload_digest=str(context["hook_payload_digest"]),
        system_service=str(context["system_service"]),
        system_operation=str(context["system_operation"]),
        execution_task_uuid=str(context["execution_task_uuid"]),
    )


def bind_execution(
    identity: PluginInvocationIdentity,
    request: ApprovalExecutionBindRequest,
) -> ApprovedExecutionScope:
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
