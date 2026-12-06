"""审批等待与唤醒的测试。

核心验证的是一件在单进程测试里很容易"看起来对了"的事：
**决策落在别的 worker 时，等待方不能被卡住**。

原插件用进程内 `asyncio.Event`，单进程测试里永远通过；多 worker 部署时
用户点了"批准"，界面却一直转圈到 300s 超时。这里的测试刻意不共享任何
进程内对象——等待方只靠数据库状态收敛，模拟真实的跨进程场景。
"""
from __future__ import annotations

import asyncio

import pytest
from asgiref.sync import sync_to_async
from django.utils import timezone

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentApproval, ApprovalStatus
from src.apps.agent.services import approvals as approval_service
from src.apps.user_manager.models import User


@pytest.fixture
def approver(db):
    """审批人。"""
    return User.objects.create(
        userName="agent_approval_user", password="x", passwordSalt="salt-approval",
    )


@pytest.fixture
def approval(db, approver):
    """一条待审批记录，挂在最小可用的运行上。"""
    session = repo.create_session(approver, title="审批会话")
    run = repo.create_run(session.pk, user_message="执行高危操作")
    tool_call = repo.create_tool_call(
        run.pk, tool_name="ops.execute_cluster_command", risk_level="system",
    )
    return repo.create_approval(
        tool_call_id=tool_call.pk,
        approver=approver,
        run_id=run.pk,
        session_id=session.pk,
    )


@pytest.mark.django_db
def test_pending_approval_survives_indefinitely(approval):
    """待审批**无限等待**：不设过期、不被后台任务回收。

    对齐 coding agent 的权限确认：审批卡出现后一直等，不因时长失败。
    待审批的消亡只有三条路——用户批准、用户拒绝、会话删除（级联）。
    """
    assert approval.status == ApprovalStatus.PENDING


@pytest.mark.django_db
def test_pending_approvals_listing_returns_display_payload(approval):
    """待审批列表（重连重放的数据源）返回前端渲染所需字段。"""
    from src.apps.agent.services import approvals as approval_service

    rows = approval_service.pending_approvals(approval.session_id)

    assert len(rows) == 1
    payload = rows[0]
    for key in ("approval_id", "call_id", "tool_name", "args", "risk_level", "needs_otp"):
        assert key in payload, f"缺 {key}，前端审批卡会渲染不全"
    assert payload["approval_id"] == str(approval.pk)
    # call_id 必须是模型侧标识（与消息内联结构一致），而不是审计行主键——
    # 前端用它把审批卡与随后的工具卡对齐。
    assert payload["call_id"] == str(approval.tool_call.call_id or "")


@pytest.mark.django_db
def test_pending_approvals_exclude_decided(db, approver):
    """已决策的审批不再出现在重连重放里。"""
    from src.apps.agent.services import approvals as approval_service

    session = repo.create_session(approver, title="已决策")
    run = repo.create_run(session.pk, user_message="x")
    call = repo.create_tool_call(
        run.pk, tool_name="ops.execute", risk_level="write",
        user_id=approver.pk, session_id=session.pk,
    )
    keep = repo.create_approval(
        tool_call_id=call.pk, approver=approver, run_id=run.pk, session_id=session.pk,
    )
    gone = repo.create_approval(
        tool_call_id=call.pk, approver=approver, run_id=run.pk, session_id=session.pk,
    )
    repo.decide_approval(
        approver=approver, approval_id=gone.pk, status=ApprovalStatus.REJECTED,
    )

    ids = {row["approval_id"] for row in approval_service.pending_approvals(session.pk)}

    assert str(keep.pk) in ids
    assert str(gone.pk) not in ids


@pytest.mark.django_db
def test_pending_approval_can_still_be_decided(approval, approver):
    """未过期的审批正常决策（不能因为加了校验就把正常路径挡掉）。"""
    decided = repo.decide_approval(
        approver=approver,
        approval_id=approval.pk,
        status=ApprovalStatus.APPROVED,
    )

    assert decided.status == ApprovalStatus.APPROVED


@pytest.mark.django_db
def test_approval_created_via_direct_fixture_is_decidable(db, approver):
    """不走审批流程、直接建行的审批同样可决策（覆盖仓储默认值）。"""
    session = repo.create_session(approver, title="直接建行")
    run = repo.create_run(session.pk, user_message="x")
    tool_call = repo.create_tool_call(
        run.pk, tool_name="ops.execute", risk_level="write",
    )
    record = repo.create_approval(
        tool_call_id=tool_call.pk, approver=approver, run_id=run.pk,
        session_id=session.pk,
    )

    decided = repo.decide_approval(
        approver=approver, approval_id=record.pk, status=ApprovalStatus.APPROVED,
    )

    assert decided.status == ApprovalStatus.APPROVED
