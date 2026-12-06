"""数据访问层测试。

重点验证两件在迁移中最容易静默丢失的东西：
1. **user scope**：原插件 SDK 用 `scope.kind=user` 自动加 `WHERE user_id=...`，
   ORM 没有这层保护，必须由仓储显式过滤。
2. **乐观锁**：版本不匹配必须拒绝写入，否则并发编辑会互相覆盖。
"""
from __future__ import annotations

import pytest

from src.apps.agent import repositories as repo
from src.apps.agent.models import (
    AgentApproval,
    AgentMessage,
    AgentSession,
    ApprovalStatus,
    SessionState,
)
# 项目没有设置 AUTH_USER_MODEL，`get_user_model()` 会返回 Django 内置的
# auth.User；本项目的用户模型是 apps.user_manager.models.User。
from src.apps.user_manager.models import User


@pytest.fixture
def users(db):
    """两个不同的用户，用于跨用户隔离测试。

    `passwordSalt` 是唯一列，两个用户必须用不同的盐。
    """
    first = User.objects.create(
        userName="agent_repo_alice", password="x", passwordSalt="salt-alice",
    )
    second = User.objects.create(
        userName="agent_repo_bob", password="x", passwordSalt="salt-bob",
    )
    return first, second


def test_session_creation_and_listing_are_scoped_to_owner(users):
    """会话列表只返回自己的会话。"""
    alice, bob = users
    repo.create_session(alice, title="alice 的会话")
    repo.create_session(bob, title="bob 的会话")

    alice_sessions = repo.list_sessions(alice)
    bob_sessions = repo.list_sessions(bob)

    assert [s.title for s in alice_sessions] == ["alice 的会话"]
    assert [s.title for s in bob_sessions] == ["bob 的会话"]


def test_cannot_read_other_users_session(users):
    """跨用户读取会话必须失败，且错误不泄露会话是否存在。"""
    alice, bob = users
    session = repo.create_session(alice, title="私密")

    with pytest.raises(repo.NotFound):
        repo.get_session(bob, session.pk)


def test_cannot_read_other_users_messages(users):
    """跨用户读取消息同样必须失败——先校验会话归属再查消息。"""
    alice, bob = users
    session = repo.create_session(alice, title="私密")
    repo.append_message(session.pk, role="user", content="机密内容")

    with pytest.raises(repo.NotFound):
        repo.list_messages(bob, session.pk)


def test_soft_delete_hides_session_from_listing(users):
    """软删除后会话不出现在列表，但记录仍在（审计需要归属）。"""
    alice, _bob = users
    session = repo.create_session(alice, title="待删")

    repo.delete_session(alice, session.pk, expected_version=session.version)

    assert repo.list_sessions(alice) == []
    row = AgentSession.objects.get(pk=session.pk)
    assert row.state == SessionState.DELETED


def test_update_with_stale_version_is_rejected(users):
    """版本不匹配必须拒绝，不能静默覆盖并发修改。"""
    alice, _bob = users
    session = repo.create_session(alice, title="原标题")

    updated = repo.update_session(alice, session.pk, expected_version=1, title="新标题")
    assert updated.title == "新标题"
    assert updated.version == 2

    # 仍带着旧版本 1 再改一次：必须冲突。
    with pytest.raises(repo.VersionConflict):
        repo.update_session(alice, session.pk, expected_version=1, title="并发覆盖")


def test_changing_provider_clears_model_name(users):
    """换供应商时必须清空模型名，否则旧模型指向不存在的目录项。"""
    alice, _bob = users
    session = repo.create_session(alice, title="会话")
    repo.update_session(
        alice, session.pk, expected_version=1,
        provider_key="p1", model_name="m1",
    )

    updated = repo.update_session(
        alice, session.pk, expected_version=2, provider_key="p2",
    )

    assert updated.provider_key == "p2"
    assert updated.model_name == ""


def test_message_seq_is_monotonic_and_unique(users):
    """消息序号必须递增且唯一——重复会让回放顺序错乱。"""
    alice, _bob = users
    session = repo.create_session(alice, title="会话")

    first = repo.append_message(session.pk, role="user", content="a")
    second = repo.append_message(session.pk, role="assistant", content="b")

    assert (first.seq, second.seq) == (1, 2)


def test_message_idempotency_returns_existing_row(users):
    """同一幂等键重复追加返回原行，不产生重复消息。"""
    alice, _bob = users
    session = repo.create_session(alice, title="会话")

    first = repo.append_message(
        session.pk, role="user", content="a", idempotency_key="msg-1",
    )
    again = repo.append_message(
        session.pk, role="user", content="a", idempotency_key="msg-1",
    )

    assert first.pk == again.pk
    assert AgentMessage.objects.filter(session_id=session.pk).count() == 1


def test_message_replay_respects_cursor(users):
    """断线重放按消息序号返回游标之后的内容。

    事件表已并入消息表（生命周期事实由消息行 + 运行状态表达），重放语义
    从「补发事件」改为「补发消息」，水位就是消息 `seq`。
    """
    alice, _bob = users
    session = repo.create_session(alice, title="会话")

    for index in range(3):
        repo.append_message(session.pk, role="user", content=f"第 {index} 条")

    replay = repo.messages_after(alice, session.pk, last_seq=1)

    assert [message.seq for message in replay] == [2, 3]
    assert repo.latest_message_seq(session.pk) == 3


def test_approval_decision_is_scoped_and_once_only(users):
    """审批只能由指定审批人决策，且只能决策一次。"""
    alice, bob = users
    session = repo.create_session(alice, title="会话")
    run = repo.create_run(session.pk, user_message="高危命令")
    call = repo.create_tool_call(run.pk, tool_name="execute_command", risk_level="write")
    approval = repo.create_approval(tool_call_id=call.pk, approver=alice, run_id=run.pk, session_id=session.pk)

    with pytest.raises(repo.NotFound):
        repo.decide_approval(
            approver=bob, approval_id=approval.pk,
            status=ApprovalStatus.APPROVED,
        )

    decided = repo.decide_approval(
        approver=alice, approval_id=approval.pk,
        status=ApprovalStatus.APPROVED, otp_verified=True,
    )
    assert decided.status == ApprovalStatus.APPROVED
    assert decided.otp_verified is True

    with pytest.raises(repo.VersionConflict):
        repo.decide_approval(
            approver=alice, approval_id=approval.pk,
            status=ApprovalStatus.REJECTED,
        )


def test_pending_approval_lookup_is_scoped_to_approver(users):
    """按 id 取待审批必须带 approver 过滤，否则能用别人的 id 决策。"""
    alice, bob = users
    session = repo.create_session(alice, title="会话")
    run = repo.create_run(session.pk, user_message="x")
    call = repo.create_tool_call(run.pk, tool_name="t")
    approval = repo.create_approval(tool_call_id=call.pk, approver=alice)

    assert repo.get_pending_approval_for_user(alice, approval.pk) is not None
    assert repo.get_pending_approval_for_user(bob, approval.pk) is None


def test_pending_approval_survives_reconnect(users):
    """待审批**无限等待**：刷新/断线不取消它。

    旧实现会在重连时把 pending 审批批量取消（因为内联等待依赖进程内
    唤醒）。挂起 + 恢复架构下审批是持久待办——用户刷新页面后审批卡必须
    还在，批准后续跑照常发生。
    """
    alice, _bob = users
    session = repo.create_session(alice, title="会话")
    run = repo.create_run(session.pk, user_message="x")
    call = repo.create_tool_call(run.pk, tool_name="t")
    approval = repo.create_approval(
        tool_call_id=call.pk, approver=alice, session_id=session.pk,
    )

    # "重连"不触发任何回收：审批仍是 pending，且生命周期完好（可决策）。
    assert AgentApproval.objects.get(pk=approval.pk).status == ApprovalStatus.PENDING
    decided = repo.decide_approval(
        approver=alice, approval_id=approval.pk, status=ApprovalStatus.APPROVED,
    )
    assert decided.status == ApprovalStatus.APPROVED