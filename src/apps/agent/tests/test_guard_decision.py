"""Agent 审批决策与 Guard 的绑定回归。"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest

from src.apps.agent import repositories as repo
from src.apps.agent.contracts import ErrorCode, EventType
from src.apps.agent.models import AgentApproval, ApprovalStatus
from src.apps.agent.services import chat
from src.apps.agent.services.chat import _decide_guard_for_approval
from src.apps.core.guard.contracts import ActorKind, GuardActor, GuardIntent, ScopeRef
from src.apps.core.guard.models import GuardConfirmation
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.user_manager.models import User


def _pending_approval(user: User) -> AgentApproval:
    """创建一条带 Guard 确认绑定的待审批。"""
    session = repo.create_session(user, title="Guard 审批")
    run = repo.create_run(session.pk, user_message="执行高危工具")
    call = repo.create_tool_call(run.pk, tool_name="ops.execute", risk_level="system")
    approval = repo.create_approval(
        tool_call_id=call.pk,
        approver=user,
        run_id=run.pk,
        session_id=session.pk,
    )
    submitted = GuardEntry().submit(
        GuardIntent(
            kind_id="agent.tool.call",
            payload={
                "approval_id": int(approval.pk),
                "run_id": int(run.pk),
                "session_id": int(session.pk),
                "tool_name": "ops.execute",
                "risk_level": "system",
                "requires_step_up": True,
                "args_digest": "a" * 64,
            },
            scope=ScopeRef(kind="system", id="agent"),
        ),
        GuardActor(kind=ActorKind.AGENT, user_id=user.pk, session_ref=str(session.pk)),
        idempotency_key=f"agent-test:{approval.pk}",
    )
    approval.metadata = {**(approval.metadata or {}), "guard_id": submitted.guard_id}
    approval.save(update_fields=["metadata"])
    return approval


@pytest.mark.django_db
def test_agent_decision_confirms_guard_and_is_idempotent() -> None:
    """会话审批批准后 Guard 确认落库；重复决策保持幂等。"""
    user = User.objects.create(userName="agent-guard-user", password="x", passwordSalt="salt-guard-1")
    approval = _pending_approval(user)

    first = _decide_guard_for_approval(approval.pk, user.pk, "approve", "totp")
    second = _decide_guard_for_approval(approval.pk, user.pk, "approve", "totp")

    assert first == ""
    assert second == ""
    guard_id = str((approval.metadata or {})["guard_id"])
    row = GuardConfirmation.objects.get(id=guard_id)
    assert row.status in {"confirmed", "dispatched", "succeeded"}
    assert row.step_up_method == "totp"


@pytest.mark.django_db
def test_agent_decision_without_guard_binding_fails_closed() -> None:
    """缺失 Guard 绑定时不得只写本地审批状态。"""
    user = User.objects.create(userName="agent-guard-user-2", password="x", passwordSalt="salt-guard-2")
    session = repo.create_session(user, title="未绑定")
    run = repo.create_run(session.pk, user_message="x")
    call = repo.create_tool_call(run.pk, tool_name="ops.execute", risk_level="system")
    approval = repo.create_approval(
        tool_call_id=call.pk,
        approver=user,
        run_id=run.pk,
        session_id=session.pk,
    )

    result = _decide_guard_for_approval(approval.pk, user.pk, "approve", "totp")

    assert result == "guard_binding_missing"
    approval.refresh_from_db()
    assert approval.status == ApprovalStatus.PENDING


def _confirm_payload(approval: AgentApproval) -> dict[str, object]:
    """构造确认 WebSocket 载荷。"""
    return {"approval_id": approval.pk, "decision": "approve", "otp_code": "123456"}


def _run_handle_confirm(approval: AgentApproval, user: User):
    """执行一次确认流程并返回消费者与续跑 mock。"""
    consumer = SimpleNamespace(send_envelope=AsyncMock())
    resumed = AsyncMock()
    with (
        patch.object(chat, "_load_owner", AsyncMock(return_value=user)),
        patch.object(
            chat,
            "_verify_approval_step_up",
            return_value=SimpleNamespace(denial_code="", message="", verified=True),
        ),
        patch.object(chat, "_resume_after_decision", resumed),
        patch("src.apps.agent.services.approvals.broadcast_approval_decision"),
    ):
        asyncio.run(chat.handle_confirm(consumer, _confirm_payload(approval)))
    return consumer, resumed


@pytest.mark.django_db
def test_step_up_uses_guard_policy_snapshot() -> None:
    """本地 metadata 未标记时，Guard 要求二次验证仍必须输码。"""
    user = User.objects.create(userName="agent-guard-stepup", password="x", passwordSalt="salt-guard-5")
    approval = _pending_approval(user)
    guard_id = str((approval.metadata or {})["guard_id"])
    GuardConfirmation.objects.filter(id=guard_id).update(step_up_required=True)

    outcome = chat._verify_approval_step_up(user, approval.pk, "")

    assert outcome.verified is False
    assert outcome.denial_code == ErrorCode.APPROVAL_FAILED


@pytest.mark.django_db(transaction=True)
def test_handle_confirm_does_not_resume_when_outbox_already_finished() -> None:
    """Guard 执行器已批准并续跑时，WS 决策不得再次触发续跑。"""
    user = User.objects.create(userName="agent-guard-outbox", password="x", passwordSalt="salt-guard-6")
    approval = _pending_approval(user)
    guard_id = str((approval.metadata or {})["guard_id"])
    AgentApproval.objects.filter(pk=approval.pk).update(status=ApprovalStatus.APPROVED)
    GuardConfirmation.objects.filter(id=guard_id).update(status="succeeded")

    consumer, resumed = _run_handle_confirm(approval, user)

    assert resumed.await_count == 0
    envelopes = [call.args[0] for call in consumer.send_envelope.await_args_list]
    assert EventType.APPROVAL_RESOLVED in envelopes
    assert EventType.ERROR not in envelopes


@pytest.mark.django_db(transaction=True)
def test_handle_confirm_rejects_cancelled_guard_without_resuming() -> None:
    """Guard 确认单已取消时，不得批准本地审批或触发续跑。"""
    user = User.objects.create(userName="agent-guard-cancel", password="x", passwordSalt="salt-guard-3")
    approval = _pending_approval(user)
    guard_id = str((approval.metadata or {})["guard_id"])
    GuardEntry().cancel_confirmation(guard_id, user.pk)

    consumer, resumed = _run_handle_confirm(approval, user)

    approval.refresh_from_db()
    assert approval.status == ApprovalStatus.PENDING
    assert resumed.await_count == 0
    envelopes = [call.args[0] for call in consumer.send_envelope.await_args_list]
    assert EventType.ERROR in envelopes


@pytest.mark.django_db(transaction=True)
def test_handle_confirm_honors_guard_cooldown() -> None:
    """冷静期未结束时只确认 Guard，不得提前批准本地审批或续跑。"""
    from django.utils import timezone

    user = User.objects.create(userName="agent-guard-cooldown", password="x", passwordSalt="salt-guard-4")
    approval = _pending_approval(user)
    guard_id = str((approval.metadata or {})["guard_id"])
    GuardConfirmation.objects.filter(id=guard_id).update(cooldown_seconds=60)

    consumer, resumed = _run_handle_confirm(approval, user)

    approval.refresh_from_db()
    row = GuardConfirmation.objects.get(id=guard_id)
    assert row.status == "confirmed"
    assert row.cooldown_until is not None and row.cooldown_until > timezone.now()
    assert approval.status == ApprovalStatus.PENDING
    assert resumed.await_count == 0
    resolved = [
        call.args
        for call in consumer.send_envelope.await_args_list
        if call.args and call.args[0] == EventType.APPROVAL_RESOLVED
    ]
    assert resolved and resolved[0][1]["status"] == ApprovalStatus.PENDING
