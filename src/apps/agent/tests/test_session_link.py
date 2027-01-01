"""跨会话消息与上下文读取测试。

安全边界：
- 只能给/读**自己的**会话；跨用户按"不存在"处理，不泄露存在性
- 收件箱领取是原子的（行锁内置位），并发领取只成功一次
- 直接改对方消息表是被禁止的：那会让对方的重放游标、seq 错乱
"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentInbox
from src.apps.agent.tools import session_link
from src.apps.agent.tools.base import ToolContext, ToolOutcome
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.session_link_tools import SESSION_LINK_TOOLS
from src.apps.user_manager.models import User


@pytest.fixture
def users(db):
    """两个用户。"""
    first = User.objects.create(
        userName="link_alice", password="x", passwordSalt="salt-link-alice",
    )
    second = User.objects.create(
        userName="link_bob", password="x", passwordSalt="salt-link-bob",
    )
    return first, second


def _ctx(user, session_id=None, run_id=None) -> ToolContext:
    """构造上下文。"""
    return ToolContext(
        user=user, user_id=int(user.pk), session_id=session_id, run_id=run_id,
    )


@pytest.mark.django_db
def test_send_and_claim_roundtrip(users):
    """发送 → 自己的另一会话领取，内容一致且置为已投递。"""
    alice, bob = users
    source = repo.create_session(alice, title="alice 来源会话")
    target = repo.create_session(alice, title="alice 目标会话")

    result = session_link.send_session_message(
        alice,
        target_session_id=int(target.pk),
        content="请帮我确认 node-a 的磁盘水位",
        source_session_id=int(source.pk),
    )

    assert result["delivered"] is False

    delivery = session_link.claim_inbox(int(target.pk))

    assert delivery.messages[0]["content"] == "请帮我确认 node-a 的磁盘水位"
    assert delivery.messages[0]["source_session_id"] == int(source.pk)
    record = AgentInbox.objects.get(pk=result["inbox_id"])
    assert record.delivered is True
    assert record.delivered_at is not None


@pytest.mark.django_db
def test_claim_is_atomic_per_message(users):
    """两次领取不重复：第二次为空。"""
    alice, _bob = users
    target = repo.create_session(alice, title="alice 会话")
    session_link.send_session_message(
        alice, target_session_id=int(target.pk), content="一条消息",
    )

    first = session_link.claim_inbox(int(target.pk))
    second = session_link.claim_inbox(int(target.pk))

    assert len(first.messages) == 1
    assert second.messages == ()


@pytest.mark.django_db
def test_cannot_send_to_other_users_session(users):
    """不能给别人的会话发消息——管理员也不行，那是伪造他人记录。"""
    alice, bob = users
    bob_session = repo.create_session(bob, title="bob 私有")

    with pytest.raises(PermissionError):
        session_link.send_session_message(
            alice, target_session_id=int(bob_session.pk), content="越权内容",
        )

    assert not AgentInbox.objects.exists()


@pytest.mark.django_db
def test_unknown_target_reports_same_as_forbidden(users):
    """不存在的会话与别人的会话返回同一错误，不泄露存在性。"""
    alice, _bob = users

    with pytest.raises(PermissionError, match="不存在或不属于当前用户"):
        session_link.send_session_message(
            alice, target_session_id=999999, content="x",
        )


@pytest.mark.django_db
def test_empty_content_rejected(users):
    """空消息拒绝。"""
    alice, bob = users
    target = repo.create_session(bob, title="bob 会话")

    with pytest.raises(ValueError, match="不能为空"):
        session_link.send_session_message(
            alice, target_session_id=int(target.pk), content="   ",
        )


@pytest.mark.django_db
def test_read_own_other_session(users):
    """可以读自己的另一个会话（用户自己的数据，不越权）。"""
    alice, _bob = users
    first = repo.create_session(alice, title="排查会话")
    repo.append_message(first.pk, role="user", content="nginx 502 的根因是上游超时")
    second = repo.create_session(alice, title="新会话")

    result = session_link.read_session_context(alice, session_id=int(first.pk))

    assert result["title"] == "排查会话"
    assert result["messages"][0]["content"].startswith("nginx 502")


@pytest.mark.django_db
def test_cannot_read_others_session(users):
    """不能读别人的会话上下文。"""
    alice, bob = users
    bob_session = repo.create_session(bob, title="bob 私密")
    repo.append_message(bob_session.pk, role="user", content="机密内容")

    with pytest.raises(PermissionError):
        session_link.read_session_context(alice, session_id=int(bob_session.pk))


@pytest.mark.django_db
def test_long_messages_truncated_on_read(users):
    """读取时单条消息截断，避免撑爆当前会话的上下文。"""
    alice, _bob = users
    source = repo.create_session(alice, title="长消息会话")
    repo.append_message(source.pk, role="user", content="x" * (session_link.MAX_MESSAGE_CHARS + 500))

    result = session_link.read_session_context(alice, session_id=int(source.pk))

    assert len(result["messages"][0]["content"]) == session_link.MAX_MESSAGE_CHARS


@pytest.mark.django_db
def test_session_brief_excludes_deleted(users):
    """会话清单不含已删除会话。"""
    alice, _bob = users
    keep = repo.create_session(alice, title="保留")
    drop = repo.create_session(alice, title="删除")
    repo.delete_session(alice, drop.pk, expected_version=1)

    brief = session_link.session_brief(alice)

    ids = {item["session_id"] for item in brief}
    assert int(keep.pk) in ids
    assert int(drop.pk) not in ids


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_send_tool_rejects_missing_target(users):
    """缺 target_session_id 明确报错。"""
    alice, _bob = users
    spec = next(item for item in SESSION_LINK_TOOLS if item.name == "send_session_message")

    result = await execute_tool(
        spec, {"content": "hi"}, _ctx(alice),
    )

    assert result.outcome is ToolOutcome.FAILED
    assert "target_session_id" in str(result.payload["error"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_inbox_tool_claims_messages(users):
    """收件箱工具领取消息。"""
    alice, _bob = users
    inbox_session = await sync_to_async(repo.create_session)(alice, title="收件箱会话")
    spec = next(item for item in SESSION_LINK_TOOLS if item.name == "session_inbox")

    await sync_to_async(session_link.send_session_message)(
        alice,
        target_session_id=int(inbox_session.pk),
        content="另一会话的结论",
    )

    result = await execute_tool(spec, {}, _ctx(alice, session_id=int(inbox_session.pk)))

    assert result.outcome is ToolOutcome.SUCCESS
    assert result.payload["total"] == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_sending_to_another_session_requires_write_access():
    for spec in SESSION_LINK_TOOLS:
        sending = spec.name == "send_session_message"
        assert spec.risk_level.value == ("write" if sending else "read")
        assert spec.plan_mode_allowed == (not sending)
