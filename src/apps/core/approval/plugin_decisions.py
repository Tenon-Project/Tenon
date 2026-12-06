from __future__ import annotations

import hashlib
import json
from uuid import UUID

from src.apps.core.approval.models import ApprovalRequest, DangerLevel
from src.apps.core.approval.services.approval_service import ApprovalService
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.plugin_sdk.errors import PluginConflictError, PluginNotFoundError, PluginPermissionError, PluginValidationError
from src.plugin_sdk.system.approval_execution import canonical_hook_payload


def _context(identity: PluginInvocationIdentity, subject: str, payload: dict) -> dict:
    if type(subject) is not str or not 1 <= len(subject) <= 64 or any(ord(c) < 32 for c in subject):
        raise PluginValidationError("审批主题非法")
    if identity.final_user_id is None and identity.source != "worker":
        raise PluginPermissionError("后台审批仅允许 worker 发起")
    canonical = canonical_hook_payload(payload)
    return {"owner": identity.caller_plugin_id, "subject": subject, "payload": json.loads(canonical), "requester_id": identity.final_user_id or 0}


def _receipt(record: ApprovalRequest) -> dict:
    return {"approval_id": str(record.uuid), "status": record.status}


def request_decision(identity: PluginInvocationIdentity, subject: str, payload: dict, *, requester_user_id: int | None = None, idempotency_key: str = "") -> dict:
    if requester_user_id is not None and (type(requester_user_id) is not int or requester_user_id != identity.final_user_id):
        raise PluginPermissionError("禁止替换审批请求者")
    if type(idempotency_key) is not str or not 1 <= len(idempotency_key) <= 128:
        raise PluginValidationError("审批必须提供有界幂等键")
    context = _context(identity, subject, payload)
    key = hashlib.sha256(f"plugin-decision:{identity.caller_plugin_id}:{idempotency_key}".encode()).hexdigest()
    resource = hashlib.sha256(canonical_hook_payload(context).encode()).hexdigest()
    result = ApprovalService().create_request(
        requester_id=context["requester_id"], subject_type="plugin_operation", subject_id=resource,
        reason=subject, danger_level=DangerLevel.HIGH, detection_source="plugin_worker",
        pending_context=context, execution_task_uuid=key, auto_approve=False, allow_solo_owner=False,
    )
    record = ApprovalRequest.objects.get(uuid=result["uuid"])
    if record.subject_id != resource or json.loads(record.pending_context) != context:
        raise PluginConflictError("审批幂等键绑定的操作已变化")
    return _receipt(record)


def get_decision(identity: PluginInvocationIdentity, approval_id: str) -> dict:
    try:
        key = UUID(approval_id)
    except (TypeError, ValueError, AttributeError) as error:
        raise PluginValidationError("审批标识非法") from error
    record = ApprovalRequest.objects.filter(uuid=key, subject_type="plugin_operation").first()
    if record is None:
        raise PluginNotFoundError("审批不存在")
    context = json.loads(record.pending_context)
    if type(context) is not dict or context.get("owner") != identity.caller_plugin_id:
        raise PluginPermissionError("审批不属于当前插件")
    if identity.final_user_id is None:
        if identity.source != "worker":
            raise PluginPermissionError("后台审批仅允许 worker 读取")
    elif identity.final_user_id != record.requester_id:
        raise PluginPermissionError("审批请求者不匹配")
    return _receipt(record)
