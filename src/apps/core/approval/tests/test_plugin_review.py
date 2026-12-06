"""审批公共服务的真实身份、所有权与恢复边界。"""

from __future__ import annotations

from dataclasses import replace
from datetime import timedelta
import json
from types import SimpleNamespace
from uuid import uuid4

from django.utils import timezone
import pytest

from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer, ApprovalStatus
from src.apps.core.approval.review_plugin_services import APPROVAL_REVIEW_PLUGIN_SERVICE, read_decision, submit_decision
from src.apps.core.plugin_services import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
from src.apps.user_manager.models import User
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.runtime import bind_context
from src.plugin_sdk.services import approval as approval_sdk
from src.plugin_sdk.system.approval_review import (
    APPROVAL_OWNER_CONTEXT_KEY, ApprovalReviewClient, ApprovalReviewDecision, ApprovalReviewRequest, ApprovalReviewScope,
)


pytestmark = pytest.mark.django_db


def user(*, can_review: bool = True) -> User:
    """创建独立账号并通过真实 LP 权限组关系授予可选审批权限。"""
    suffix = uuid4().hex[:10]
    value = User.objects.create(userName='review-' + suffix, password='unused-test-hash',
        passwordSalt=uuid4().hex, isNewUser=False, disable=False)
    if can_review:
        code, _created = PermissionCode.objects.get_or_create(code='approval.review', defaults={'module_id': 'approval'})
        group, _created = PermissionGroup.objects.get_or_create(
            key='review-' + suffix, defaults={'name': 'review-' + suffix, 'weight': 200}
        )
        GroupPermissionNode.objects.get_or_create(
            group=group, node=code.code, context_hash='global', defaults={'value': True, 'contexts': {}}
        )
        UserGroupMembership.objects.get_or_create(
            user=value, group=group, context_hash='global', defaults={'contexts': {}}
        )
    return value


def request(*, requester: User, reviewers: tuple[User, ...], owner: str | None = 'sample-client',
            required: int = 1, step_up: bool = False) -> tuple[ApprovalRequest, ApprovalReviewScope]:
    """建立有完整资源绑定的宿主审批记录及真实待决审批人。"""
    project_id, resource_id = str(uuid4()), str(uuid4())
    context: dict[str, object] = {'project_id': project_id}
    if owner is not None:
        context[APPROVAL_OWNER_CONTEXT_KEY] = owner
    stored = ApprovalRequest.objects.create(subject_type='resource.release', subject_id=resource_id,
        requester_id=requester.id, pending_context=json.dumps(context), required_reviewers=required,
        requires_step_up=step_up)
    for reviewer in reviewers:
        ApprovalReviewer.objects.create(request=stored, reviewer_id=reviewer.id)
    return stored, ApprovalReviewScope(str(stored.uuid), stored.subject_type, resource_id, project_id, requester.id)


def identity(actor: User, scope: ApprovalReviewScope, *, caller: str = 'sample-client') -> PluginInvocationIdentity:
    """构造等同宿主注入形态的最终用户与项目调用身份。"""
    return PluginInvocationIdentity(caller_plugin_id=caller, final_user_id=actor.id,
        project_ids=(scope.project_id,), invocation_id=str(uuid4()), source='http')


@pytest.mark.parametrize('approved', [True, False])
def test_real_reviewer_decides_once_and_receipt_preserves_actual_actor(approved: bool) -> None:
    """批准与驳回均使用真实用户，重复调用不重复记录决定。"""
    requester, reviewer = user(), user()
    stored, scope = request(requester=requester, reviewers=(reviewer,))
    actor = identity(reviewer, scope)
    result = submit_decision(actor, ApprovalReviewRequest(scope, approved, 'review result'))
    assert result.status == ('approved' if approved else 'rejected')
    assert result.resolved_by_user_id == reviewer.id
    repeated = submit_decision(actor, ApprovalReviewRequest(scope, approved, 'ignored repeat'))
    assert repeated == result
    row = ApprovalReviewer.objects.get(request=stored, reviewer_id=reviewer.id)
    assert row.approved is approved and row.note == 'review result'
    assert read_decision(actor, scope) == result


@pytest.mark.parametrize('case', ['self', 'not-reviewer', 'no-permission', 'disabled', 'missing-user'])
def test_review_does_not_select_or_inherit_another_reviewers_identity(case: str) -> None:
    """拒绝自审批、未分配者、撤权账号与不存在账号，保持记录不变。"""
    requester, reviewer = user(), user()
    actor = requester if case == 'self' else user(can_review=case != 'no-permission')
    if case == 'disabled':
        actor.disable = True
        actor.save(update_fields=['disable'])
    stored, scope = request(requester=requester, reviewers=(reviewer,))
    invocation = identity(actor, scope)
    if case == 'missing-user':
        invocation.final_user_id = 2**31 - 1
    with pytest.raises(PluginPermissionError):
        submit_decision(invocation, ApprovalReviewRequest(scope, True))
    stored.refresh_from_db()
    assert stored.status == 'pending' and stored.resolved_by_id is None
    assert ApprovalReviewer.objects.get(request=stored).approved is None


@pytest.mark.parametrize('case', ['caller', 'project-scope', 'resource', 'operation', 'requester', 'stored-project'])
def test_review_scope_mismatches_are_rejected_before_recording_a_vote(case: str) -> None:
    """来源插件、委托范围、业务对象与原请求者均不能被替换。"""
    requester, reviewer = user(), user()
    stored, scope = request(requester=requester, reviewers=(reviewer,))
    actor = identity(reviewer, scope)
    if case == 'caller':
        actor.caller_plugin_id = 'another-client'
    elif case == 'project-scope':
        actor.project_ids = (str(uuid4()),)
    elif case == 'resource':
        scope = replace(scope, resource_id=str(uuid4()))
    elif case == 'operation':
        scope = replace(scope, operation='resource.delete')
    elif case == 'requester':
        scope = replace(scope, requester_user_id=reviewer.id)
    else:
        actor.project_ids = ()
        scope = replace(scope, project_id=str(uuid4()))
    with pytest.raises(PluginPermissionError):
        submit_decision(actor, ApprovalReviewRequest(scope, True))
    assert ApprovalReviewer.objects.get(request=stored).approved is None


def test_multiple_reviewers_and_step_up_policy_do_not_become_plugin_local_approval() -> None:
    """单个投票不能提前完成多人审批，二次验证要求不能被绕过。"""
    requester, first, second = user(), user(), user()
    stored, scope = request(requester=requester, reviewers=(first, second), required=2)
    result = submit_decision(identity(first, scope), ApprovalReviewRequest(scope, True))
    assert result.status == 'pending' and result.resolved_by_user_id == 0
    result = submit_decision(identity(second, scope), ApprovalReviewRequest(scope, True))
    assert result.status == 'approved' and result.resolved_by_user_id == second.id
    protected, protected_scope = request(requester=requester, reviewers=(first,), step_up=True)
    with pytest.raises(PluginPermissionError):
        submit_decision(identity(first, protected_scope), ApprovalReviewRequest(protected_scope, True))
    assert ApprovalReviewer.objects.get(request=protected).approved is None


def test_write_failure_leaves_consistent_database_state(monkeypatch: pytest.MonkeyPatch) -> None:
    """审批写入后异常由服务事务整体回滚（不残留投票与状态翻转）。"""
    from src.apps.core.approval.services.approval_service import ApprovalService

    requester, reviewer = user(), user()
    pending, pending_scope = request(requester=requester, reviewers=(reviewer,))
    original = ApprovalService.approve

    def failed_after_write(service: ApprovalService, approval_id: str, **kwargs: object) -> dict[str, object]:
        """在真实审批写入后注入失败，以验证外层事务回滚。"""
        original(service, approval_id, **kwargs)
        raise RuntimeError('injected post-write failure')

    monkeypatch.setattr(ApprovalService, 'approve', failed_after_write)
    with pytest.raises(RuntimeError):
        submit_decision(identity(reviewer, pending_scope), ApprovalReviewRequest(pending_scope, True))
    pending.refresh_from_db()
    assert pending.status == 'pending'
    assert ApprovalReviewer.objects.get(request=pending).approved is None


def test_ownerless_historical_requests_are_read_only_and_require_original_user_visibility() -> None:
    """历史记录不猜测插件所有权，仅允许有权用户读取已确认终态。"""
    requester, reviewer = user(), user()
    stored, scope = request(requester=requester, reviewers=(reviewer,), owner=None)
    with pytest.raises(PluginPermissionError):
        submit_decision(identity(reviewer, scope), ApprovalReviewRequest(scope, True))
    stored.status = ApprovalStatus.APPROVED
    stored.resolved_by_id = reviewer.id
    stored.save(update_fields=['status', 'resolved_by_id'])
    assert read_decision(identity(requester, scope), scope).status == 'approved'
    with pytest.raises(PluginPermissionError):
        read_decision(identity(user(), scope), scope)


def test_sdk_source_binding_uses_host_identity_and_rejects_cross_scope_idempotency(monkeypatch: pytest.MonkeyPatch) -> None:
    """SDK 来源来自宿主调用身份，不能用可变上下文或重复键替换。"""
    from src.apps.core.approval.services.approval_service import ReviewerResolver

    requester, reviewer = user(), user()
    monkeypatch.setattr(ReviewerResolver, 'resolve_reviewer_ids', lambda _self, _user: [reviewer.id])
    project_id, resource_id = str(uuid4()), str(uuid4())
    invocation = create_invocation_context(caller_plugin_id='system', target_plugin_id='sample-client',
        capability='plugin.route', callable_name='request-review', actor_user_id=requester.id, project_ids=(project_id,))
    with InvocationContextManager(invocation), bind_context(SimpleNamespace(plugin_id='spoofed-client')):
        first = approval_sdk.request_decision(operation='resource.release', resource_id=resource_id,
            requester_user_id=requester.id, idempotency_token='review-' + resource_id, pending_context={'project_id': project_id})
        repeated = approval_sdk.request_decision(operation='resource.release', resource_id=resource_id,
            requester_user_id=requester.id, idempotency_token='review-' + resource_id, pending_context={'project_id': project_id})
        foreign = approval_sdk.request_decision(operation='resource.delete', resource_id=resource_id,
            requester_user_id=requester.id, idempotency_token='review-' + resource_id, pending_context={'project_id': project_id})
        forged = approval_sdk.request_decision(operation='resource.release', resource_id=resource_id,
            requester_user_id=requester.id, pending_context={APPROVAL_OWNER_CONTEXT_KEY: 'another-client'})
    assert first['approval_id'] == repeated['approval_id']
    assert foreign['decision'] == forged['decision'] == 'unavailable'
    stored = ApprovalRequest.objects.get(uuid=first['approval_id'])
    assert json.loads(stored.pending_context)[APPROVAL_OWNER_CONTEXT_KEY] == 'sample-client'


def test_dispatcher_requires_declaration_and_audits_actual_final_user() -> None:
    """真实分发器拒绝未声明操作，并保留真实审批人的审计身份。"""
    requester, reviewer = user(), user()
    _stored, scope = request(requester=requester, reviewers=(reviewer,))
    audits = []
    dispatcher = SystemServiceDispatcher(SystemServiceRegistry((APPROVAL_REVIEW_PLUGIN_SERVICE,)), audit_sink=audits.append)
    actor = identity(reviewer, scope)
    payload = ApprovalReviewRequest(scope, True)
    with pytest.raises(PluginPermissionError):
        dispatcher.dispatch(actor, (), 'approval_review', 'decision.submit', payload)
    grant = SystemOperationGrant('approval_review', 'decision.submit', 'Review an owned resource')
    result = dispatcher.dispatch(actor, (grant,), 'approval_review', 'decision.submit', payload)
    assert type(result) is ApprovalReviewDecision and result.resolved_by_user_id == reviewer.id
    assert audits[-1].identity.final_user_id == reviewer.id


@pytest.mark.parametrize('value', ['false', 1, None])
def test_review_request_rejects_non_boolean_decisions(value: object) -> None:
    """宽松布尔输入不能转换为批准。"""
    scope = ApprovalReviewScope(str(uuid4()), 'resource.release', str(uuid4()), str(uuid4()), 1)
    with pytest.raises(TypeError):
        ApprovalReviewRequest(scope, value)


@pytest.mark.parametrize('foreign_scope', [True, False])
def test_sdk_rechecks_the_actual_create_receipt_after_idempotency_race(monkeypatch: pytest.MonkeyPatch, foreign_scope: bool) -> None:
    """创建窗口内出现同键记录时，重新验证真实记录范围及终态。"""
    from src.apps.core.approval.services.approval_service import ApprovalService

    requester, reviewer = user(), user()
    project_id, resource_id = str(uuid4()), str(uuid4())
    token = 'race-' + uuid4().hex
    context = {'project_id': project_id, APPROVAL_OWNER_CONTEXT_KEY: 'sample-client'}
    created: list[ApprovalRequest] = []

    def concurrent_create(_service: ApprovalService, **_kwargs: object) -> dict[str, str]:
        """在预读与创建之间插入真实已批准记录，复现并发胜出回执。"""
        stored = ApprovalRequest.objects.create(subject_type='resource.release',
            subject_id=str(uuid4()) if foreign_scope else resource_id, requester_id=requester.id,
            pending_context=json.dumps(context), execution_task_uuid=token,
            status=ApprovalStatus.APPROVED,
            resolved_by_id=reviewer.id, resolution_note='confirmed')
        created.append(stored)
        return {'uuid': str(stored.uuid)}

    monkeypatch.setattr(ApprovalService, 'create_request', concurrent_create)
    invocation = create_invocation_context(caller_plugin_id='system', target_plugin_id='sample-client',
        capability='plugin.route', callable_name='request-review', actor_user_id=requester.id, project_ids=(project_id,))
    with InvocationContextManager(invocation):
        receipt = approval_sdk.request_decision(operation='resource.release', resource_id=resource_id,
            requester_user_id=requester.id, idempotency_token=token, pending_context={'project_id': project_id})
    assert len(created) == 1
    if foreign_scope:
        assert receipt['decision'] == 'unavailable' and receipt['approval_id'] == ''
    else:
        assert receipt['decision'] == receipt['status'] == 'approved'
        assert receipt['approval_id'] == str(created[0].uuid) and receipt['resolution_note'] == 'confirmed'
