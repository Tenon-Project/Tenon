"""审批通过后的业务恢复与集群命令分发边界。"""
from uuid import uuid4
from unittest.mock import patch

import pytest

from src.apps.core.approval.hooks import on_approval_granted
from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus

pytestmark = pytest.mark.security


def _make_paused_task() -> "object":
    """造一个真实的"门控拦截落 paused"集群命令（恢复边界测试夹具）。

    P0-1 修复后 ``_resume_execution`` 必须确认任务仍在审批等待
    （``paused`` 且未进入执行面）才回落 ``pending`` 并入队；基线测试此前用
    空悬的 ``execution_task_uuid``（无对应任务行）断言"仍会入队"，已不成立。
    夹具反映生产事实：任务先在 create/retry 门控拦截时落库为 paused，
    审批通过后恢复执行——resume 才能命中真实行。
    """
    from src.apps.group.commandExecution.models import ClusterExecute
    from src.apps.group.manager.models import Node_Group
    from src.apps.user_manager.models import User

    owner = User.objects.create(
        userName=f"resume-owner-{uuid4().hex[:6]}",
        password="x" * 32,
        passwordSalt=f"resume-salt-{uuid4().hex[:8]}",
    )
    group = Node_Group.objects.create(
        name=f"resume-scope-{uuid4().hex[:6]}", leader=owner,
    )
    return ClusterExecute.objects.create(
        group=group, user=owner, shell="echo resume-scope", phase="paused",
    )


@pytest.mark.django_db
@pytest.mark.parametrize('subject_type', [
    'resource.delete', 'cluster_command', 'playbook_run', 'node_maintenance',
    'node_maintenance_window', 'node_maintenance_preview', 'cluster_maintenance_run', 'node_system_management',
])
def test_plugin_approval_token_is_not_a_cluster_command(subject_type: str) -> None:
    """插件审批的任意幂等键不能进入集群命令执行队列。"""
    approval = ApprovalRequest.objects.create(subject_type=subject_type, subject_id=str(uuid4()),
        requester_id=123, status=ApprovalStatus.APPROVED, detection_source='plugin_api',
        execution_task_uuid='request-key:' + uuid4().hex)
    with patch('src.apps.core.approval.hooks.TaskQueue.enqueue') as enqueue:
        result = on_approval_granted({'request_uuid': str(approval.uuid)})
    assert result['success'] is True
    enqueue.assert_not_called()
    approval.refresh_from_db()
    assert approval.resumed_at is None


@pytest.mark.django_db
def test_cluster_command_approval_still_resumes_exactly_once() -> None:
    """真实集群命令保持既有幂等分发与任务归属。"""
    task = _make_paused_task()
    approval = ApprovalRequest.objects.create(subject_type='cluster_command', subject_id=str(task.uuid),
        requester_id=123, status=ApprovalStatus.APPROVED, detection_source='rule', execution_task_uuid=str(task.uuid))
    with patch('src.apps.core.approval.hooks.TaskQueue.enqueue') as enqueue:
        first = on_approval_granted({'request_uuid': str(approval.uuid)})
        second = on_approval_granted({'request_uuid': str(approval.uuid)})
    assert first['success'] is second['success'] is True
    enqueue.assert_called_once_with(queue='command_dispatch', task_type='command.execute',
        payload={'task_uuid': str(task.uuid)}, idempotency_key='command:' + str(task.uuid))


@pytest.mark.django_db
@pytest.mark.parametrize('subject_type,source', [
    ('resource.delete', 'plugin_api'),
    ('plugin_delegated_operation', 'plugin_declared_operation'),
    ('runtime_host_force_release', 'rule'),
    ('cluster_command', 'empty_task'),
])
def test_plugin_callbacks_do_not_starve_host_resume_scan(subject_type: str, source: str) -> None:
    """待业务回调的插件审批不占用宿主命令恢复批次。"""
    from src.apps.core.approval.tasks import resume_approved_approval_requests

    business = ApprovalRequest.objects.create(subject_type=subject_type, subject_id=str(uuid4()),
        requester_id=123, status=ApprovalStatus.APPROVED, detection_source='rule' if source == 'empty_task' else source,
        execution_task_uuid='' if source == 'empty_task' else 'business-key:' + uuid4().hex)
    task = _make_paused_task()
    command = ApprovalRequest.objects.create(subject_type='cluster_command', subject_id=str(task.uuid),
        requester_id=123, status=ApprovalStatus.APPROVED, execution_task_uuid=str(task.uuid))
    with patch('src.apps.core.approval.hooks.TaskQueue.enqueue') as enqueue:
        with patch('src.apps.core.approval.hooks.on_approval_granted', wraps=on_approval_granted) as resume:
            assert resume_approved_approval_requests(limit=1) == 1
            assert resume_approved_approval_requests(limit=1) == 0
    resume.assert_called_once_with({'request_uuid': str(command.uuid)})
    enqueue.assert_called_once()
    command.refresh_from_db()
    business.refresh_from_db()
    assert command.resumed_at is not None
    assert business.resumed_at is None


@pytest.mark.django_db
def test_waiting_host_request_is_not_counted_as_resumed() -> None:
    """没有执行任务的宿主审批保持等待，不伪报恢复成功。"""
    from src.apps.core.approval.tasks import resume_approved_approval_requests

    approval = ApprovalRequest.objects.create(subject_type='cluster_command', subject_id=str(uuid4()),
        requester_id=123, status=ApprovalStatus.APPROVED)
    with patch('src.apps.core.approval.hooks.TaskQueue.enqueue') as enqueue:
        assert resume_approved_approval_requests(limit=1) == 0
    approval.refresh_from_db()
    assert approval.resumed_at is None
    enqueue.assert_not_called()
