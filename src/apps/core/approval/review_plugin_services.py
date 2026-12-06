"""向插件提供保留宿主审批身份与策略边界的中性系统服务。"""

from __future__ import annotations

import json

from django.db import transaction

from src.apps.core.authz import AuthorizationService
from src.apps.core.plugin_services import PluginInvocationIdentity, SystemOperationSpec, SystemServiceSpec
from src.apps.user_manager.models import User
from src.plugin_sdk.errors import PluginPermissionError, PluginNotFoundError, PluginConflictError
from src.plugin_sdk.system.approval_review import (
    APPROVAL_OWNER_CONTEXT_KEY, ApprovalReviewDecision, ApprovalReviewRequest, ApprovalReviewScope,
)

from .models import ApprovalRequest, ApprovalReviewer, ApprovalStatus
from .services.approval_service import ApprovalService


def _bound_request(identity: PluginInvocationIdentity, scope: ApprovalReviewScope, *, write: bool) -> tuple[ApprovalRequest, User]:
    """校验来源插件、最终用户、项目及原业务对象，禁止审批人替换。"""
    if type(scope) is not ApprovalReviewScope:
        raise TypeError('approval scope is invalid')
    if type(identity.final_user_id) is not int or identity.final_user_id < 1:
        raise PluginPermissionError('approval.final_user_required')
    user = User.objects.filter(id=identity.final_user_id).exclude(disable=True).first()
    if user is None or identity.project_ids and scope.project_id not in identity.project_ids:
        raise PluginPermissionError('approval.scope_denied')
    query = ApprovalRequest.objects.select_for_update() if write else ApprovalRequest.objects
    stored = query.filter(uuid=scope.approval_id).first()
    if stored is None:
        raise PluginNotFoundError('approval.not_found')
    if (stored.subject_type, stored.subject_id, stored.requester_id) != (
            scope.operation, scope.resource_id, scope.requester_user_id):
        raise PluginPermissionError('approval.scope_denied')
    try:
        context = json.loads(stored.pending_context)
    except (TypeError, json.JSONDecodeError) as error:
        raise PluginPermissionError('approval.scope_denied') from error
    if type(context) is not dict:
        raise PluginPermissionError('approval.scope_denied')
    owner = context.get(APPROVAL_OWNER_CONTEXT_KEY)
    if owner is None and not write and stored.status in ApprovalStatus.TERMINAL:
        visible = stored.requester_id == user.id or ApprovalReviewer.objects.filter(request=stored, reviewer_id=user.id).exists()
        if not visible:
            raise PluginPermissionError('approval.scope_denied')
    elif owner != identity.caller_plugin_id or context.get('project_id') != scope.project_id:
        raise PluginPermissionError('approval.scope_denied')
    if write and not AuthorizationService().check_user_permission(user, 'approval.review'):
        raise PluginPermissionError('approval.review_denied')
    return stored, user


def _decision(stored: ApprovalRequest) -> ApprovalReviewDecision:
    """只返回已确认的审批状态和处理结果。"""
    return ApprovalReviewDecision(str(stored.uuid), stored.status, stored.resolved_by_id or 0, stored.resolution_note)


def read_decision(identity: PluginInvocationIdentity, scope: ApprovalReviewScope) -> ApprovalReviewDecision:
    """读取来源与资源均匹配的审批事实。"""
    stored, _user = _bound_request(identity, scope, write=False)
    return _decision(stored)


def submit_decision(identity: PluginInvocationIdentity, request: ApprovalReviewRequest) -> ApprovalReviewDecision:
    """以真实最终用户审批，保留自审批、多人审批和二次验证策略。"""
    if type(request) is not ApprovalReviewRequest:
        raise TypeError('approval review request is invalid')
    with transaction.atomic():
        stored, user = _bound_request(identity, request.scope, write=True)
        if stored.status == ApprovalStatus.PENDING:
            try:
                if request.approved:
                    ApprovalService().approve(str(stored.uuid), reviewer_id=user.id, note=request.note)
                else:
                    ApprovalService().reject(str(stored.uuid), reviewer_id=user.id, note=request.note)
            except PermissionError as error:
                raise PluginPermissionError('approval.review_denied') from error
            except ValueError as error:
                raise PluginConflictError('approval.decision_conflict') from error
        stored.refresh_from_db()
        return _decision(stored)


APPROVAL_REVIEW_PLUGIN_SERVICE = SystemServiceSpec(
    name='approval_review',
    operations=(
        SystemOperationSpec(name='decision.read', request_type=ApprovalReviewScope, response_type=ApprovalReviewDecision,
            handler=read_decision, effect='read', audit='sensitive_read', max_calls=60, window_seconds=60),
        SystemOperationSpec(name='decision.submit', request_type=ApprovalReviewRequest, response_type=ApprovalReviewDecision,
            handler=submit_decision, effect='write', audit='write', max_calls=20, window_seconds=60),
    ),
)
