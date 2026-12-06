"""审批工作流 SDK 服务接口。

提供给插件调用的稳定审批服务接口。
替代原 call_plugin_api('approval-core', 'request_decision', ...) 调用模式。

使用方式：
    from src.plugin_sdk.services import approval
    result = approval.request_decision(
        operation='resource.delete',
        resource_id='proj-123',
        requester_user_id=1,
        reason='删除项目',
    )
"""
from __future__ import annotations

import json
from typing import Optional

from src.plugin_sdk.system.approval_review import APPROVAL_OWNER_CONTEXT_KEY


def request_decision(
    *,
    operation: str,
    resource_id: str,
    requester_user_id: int,
    reason: str = "",
    urgency: str = "normal",
    idempotency_token: str = "",
    pending_context: Optional[dict] = None,
) -> dict:
    """请求审批决策。

    返回 dict 包含:
        - approval_id: 审批请求 UUID
        - decision/status: 'pending' | 'approved' | 'denied' | 'expired' | 'unavailable'
        - resolution_note: 处理备注（终端状态时有值）

    当审批服务不可用时返回 {'approval_id': '', 'decision': 'unavailable', 'reason': '...'}
    """
    from src.apps.core.approval.services.approval_service import ApprovalService
    from src.apps.core.approval.models import ApprovalRequest, DangerLevel

    try:
        from src.apps.plugin.core.invocation import get_current_invocation
        from src.plugin_sdk.runtime import get_actor_user_id

        context = dict(pending_context or {})
        if APPROVAL_OWNER_CONTEXT_KEY in context:
            raise ValueError('approval owner must not be supplied')
        invocation = get_current_invocation()
        owner = invocation.target_plugin_id if invocation is not None else ''
        actor = get_actor_user_id(default=None)
        if owner:
            if actor is not None and actor != requester_user_id:
                raise PermissionError('approval requester differs from current user')
            context[APPROVAL_OWNER_CONTEXT_KEY] = owner
        if idempotency_token:
            existing = ApprovalRequest.objects.filter(execution_task_uuid=idempotency_token).order_by("-created_at").first()
            if existing:
                stored_context = json.loads(existing.pending_context or '{}')
                if ((existing.subject_type, existing.subject_id, existing.requester_id) !=
                        (operation, resource_id, requester_user_id) or type(stored_context) is not dict
                        or stored_context != context):
                    raise PermissionError('approval idempotency scope differs')
                decision = _public_decision(existing.status)
                return {
                    "approval_id": str(existing.uuid),
                    "decision": decision,
                    "status": decision,
                    "resolution_note": existing.resolution_note,
                }

        svc = ApprovalService()
        request_data = svc.create_request(
            requester_id=requester_user_id,
            subject_type=operation,
            subject_id=resource_id,
            reason=reason or operation,
            danger_level=DangerLevel.MEDIUM,
            detection_source="plugin_api",
            pending_context=context,
            execution_task_uuid=idempotency_token,
        )
        stored = ApprovalRequest.objects.get(uuid=request_data['uuid'])
        stored_context = json.loads(stored.pending_context or '{}')
        if ((stored.subject_type, stored.subject_id, stored.requester_id) !=
                (operation, resource_id, requester_user_id) or type(stored_context) is not dict
                or stored_context != context):
            raise PermissionError('approval idempotency scope differs')
        decision = _public_decision(stored.status)
        return {
            "approval_id": str(stored.uuid),
            "decision": decision,
            "status": decision,
            "resolution_note": stored.resolution_note,
        }
    except Exception as exc:
        from src.plugin_sdk.logger import Log
        Log.warning(f"[sdk.approval] request_decision 异常: {exc}")
        return {
            "approval_id": "",
            "decision": "unavailable",
            "status": "unavailable",
            "reason": str(exc),
        }


def get_decision(approval_id: str) -> dict:
    """查询审批决策状态。

    返回 dict 包含:
        - decision/status: 'pending' | 'approved' | 'denied' | 'expired' | 'unavailable'
        - resolution_note: 处理备注
    """
    from src.apps.core.approval.services.approval_service import ApprovalService

    if not approval_id:
        return {"decision": "unavailable", "status": "unavailable", "reason": "approval_id required"}

    try:
        svc = ApprovalService()
        detail = svc.get_request_detail(approval_id)
        if not detail:
            return {"decision": "unavailable", "status": "unavailable", "reason": "审批请求不存在"}
        decision = _public_decision(detail["status"])
        return {
            "decision": decision,
            "status": decision,
            "resolution_note": detail.get("resolution_note", ""),
        }
    except Exception as exc:
        from src.plugin_sdk.logger import Log
        Log.warning(f"[sdk.approval] get_decision 异常: {exc}")
        return {"decision": "unavailable", "status": "unavailable", "reason": str(exc)}


def list_approved_unresumed(
    *,
    subject_types: tuple[str, ...] | list[str] | None = None,
    limit: int = 50,
) -> list[dict]:
    """列出已审批通过但尚未由业务回调恢复执行的请求。"""
    from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus

    try:
        safe_limit = min(max(int(limit), 1), 500)
    except (TypeError, ValueError):
        safe_limit = 50

    qs = ApprovalRequest.objects.filter(
        status=ApprovalStatus.APPROVED,
        resumed_at__isnull=True,
    )
    if subject_types:
        qs = qs.filter(subject_type__in=[str(item) for item in subject_types if item])

    requests = qs.order_by("resolved_at", "created_at")[:safe_limit]
    return [_request_to_public_dict(item) for item in requests]


def mark_resumed(approval_id: str) -> bool:
    """将审批请求标记为已恢复执行。

    只允许从 approved 且 resumed_at 为空的状态转移，天然支持并发幂等。
    """
    if not approval_id:
        return False

    from django.utils import timezone

    from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus

    try:
        updated = ApprovalRequest.objects.filter(
            uuid=str(approval_id),
            status=ApprovalStatus.APPROVED,
            resumed_at__isnull=True,
        ).update(resumed_at=timezone.now())
    except (TypeError, ValueError):
        return False
    return updated == 1


def _public_decision(status: str) -> str:
    if status == "rejected":
        return "denied"
    return status


def _request_to_public_dict(request) -> dict:
    try:
        pending_context = json.loads(request.pending_context or "{}")
    except (TypeError, json.JSONDecodeError):
        pending_context = {}
    if not isinstance(pending_context, dict):
        pending_context = {}
    pending_context.pop(APPROVAL_OWNER_CONTEXT_KEY, None)

    return {
        "approval_id": str(request.uuid),
        "uuid": str(request.uuid),
        "subject_type": request.subject_type,
        "subject_id": request.subject_id,
        "requester_id": request.requester_id,
        "status": _public_decision(request.status),
        "decision": _public_decision(request.status),
        "reason": request.reason,
        "resolution_note": request.resolution_note,
        "pending_context": pending_context,
        "execution_task_uuid": request.execution_task_uuid,
        "resumed_at": str(request.resumed_at) if request.resumed_at else None,
    }
