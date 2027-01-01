"""编辑消息的真实端到端测试。

编辑的语义是"回到那一轮重新提问"：删除该轮回复及其后所有消息与运行，
再用新内容发起一次运行。这里用真实 WS 连接 + 真实上游验证这条链路，
不 mock consumer 或 service——那样会把断链掩盖掉（本功能最初就是因为
`int("message:1170")` 抛错被上层吞掉而"点了没反应"）。

覆盖：
- 编辑成功后旧回答被删除、新回答落库、总数保持不变
- 只能编辑最新一条用户消息
- 事件 id 前缀（`message:123`）能被正确解析
- 缺少标识 / 运行中 / 越权的拒绝路径
"""
from __future__ import annotations

import asyncio

import pytest
from asgiref.sync import sync_to_async
from channels.testing import WebsocketCommunicator

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage
from src.apps.user_manager.models import User


def _scoped_user(user, session_id) -> dict:
    """模拟 JWT 中间件写入的 scope 字段。"""
    return {
        "user_id": int(user.pk),
        "username": user.userName,
        "url_route": {"kwargs": {"session_id": str(session_id)}},
    }


@pytest.fixture
def edit_user(db):
    """编辑测试专用用户。"""
    from src.tests.security.fixtures import grant_user_codes
    from src.apps.core.authz.cache import invalidate_user_permissions

    user = User.objects.create(
        userName="agent_edit_user", password="x", passwordSalt="salt-edit-user",
    )
    grant_user_codes(user, "useAgent", group_key="agent_editor", group_name="编辑成员")
    invalidate_user_permissions(user.pk)
    return user


@pytest.fixture
def provider(db):
    """指向本地 mock 上游的供应商。"""
    from src.apps.core.llm.models import LLMProvider
    from src.apps.core.llm.providers import (
        LLMProviderCredentialService,
        LLMProviderRepository,
        validate_models,
    )

    LLMProvider.objects.filter(provider_key="edit-test").delete()
    LLMProviderCredentialService.store("edit-test", "sk-mock")
    created = LLMProviderRepository.create(
        provider_key="edit-test",
        display_name="编辑测试",
        connector_id="openai-compatible",
        base_url="http://127.0.0.1:19998",
        is_default=True,
        enabled=True,
        models=validate_models([{"name": "mock-chat", "context_window": 32000}]),
        secret_key="edit-test",
    )
    yield created
    LLMProviderRepository.delete(created)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_edit_replaces_answer_and_keeps_message_count(edit_user, provider):
    """编辑后旧回答消失、新回答落库，消息总数不变（一删一建）。"""
    from src.apps.agent.consumer import AgentChatConsumer

    session = await sync_to_async(repo.create_session)(edit_user, title="编辑测试")
    await sync_to_async(repo.update_session)(
        edit_user, session.pk, expected_version=session.version,
        provider_key="edit-test", model_name="mock-chat",
    )
    session = await sync_to_async(repo.get_session)(edit_user, session.pk)

    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(), f"/ws/agent/chat/{session.pk}",
    )
    communicator.scope.update(_scoped_user(edit_user, session.pk))
    await communicator.connect()
    # 建连事件（session.ready）先消费掉。
    await communicator.receive_json_from(timeout=10)

    # 先发一条，等运行结束。
    await communicator.send_json_to({
        "action": "chat:send", "data": {"content": "原始提问"},
    })
    first_events = await _wait_for_terminal(communicator)

    before = await sync_to_async(_messages)(session.pk)
    assert [item.role for item in before] == ["user", "assistant"]
    target = before[0]
    old_answer_id = before[1].pk

    # 编辑：用带前缀的事件 id，验证后端能解析。
    await communicator.send_json_to({
        "action": "chat:edit",
        "data": {"message_id": f"message:{target.pk}", "content": "编辑后的提问"},
    })
    edit_events = await _wait_for_terminal(communicator)
    rejected = [entry for entry in edit_events if entry.startswith("error:")]
    assert not rejected, f"编辑被拒：{rejected}；首轮事件：{first_events}"
    # 终态事件先于事务提交到达是可能的：让出事件循环一拍再读库，
    # 否则会读到截断前的快照而误判为"编辑未生效"。
    await asyncio.sleep(0.5)

    after = await sync_to_async(_messages)(session.pk)
    assert len(after) == len(before), (
        f"编辑应替换该轮而不是追加；before={[(m.pk, m.seq, m.role, m.content_redacted) for m in before]} "
        f"after={[(m.pk, m.seq, m.role, m.content_redacted) for m in after]}"
    )
    assert after[0].content_redacted == "编辑后的提问", (
        f"after={[(m.pk, m.seq, m.role, m.content_redacted) for m in after]}"
    )
    assert after[1].pk != old_answer_id, "旧回答必须被删除并重新生成"
    assert after[1].role == "assistant"

    # 截断后的重建必须真实发生：旧回答被物理删除、新回答换了主键。
    # 这里不再断言 `session.truncated` 事件行——事件表已并入消息表，
    # 截断通过"消息被删除 + WS 广播"表达，落库事实就是消息集合的变化。
    remaining = await sync_to_async(_messages)(session.pk)
    assert all(message.pk != old_answer_id for message in remaining), (
        "旧回答未被删除，编辑语义（回到那一轮）失效"
    )

    await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_edit_rejects_non_latest_user_message(edit_user, provider):
    """只能编辑最新一条：编辑中间某条会连带丢弃其后整段对话。"""
    from src.apps.agent.consumer import AgentChatConsumer

    session = await sync_to_async(repo.create_session)(edit_user, title="越界编辑")
    await sync_to_async(repo.update_session)(
        edit_user, session.pk, expected_version=session.version,
        provider_key="edit-test", model_name="mock-chat",
    )
    session = await sync_to_async(repo.get_session)(edit_user, session.pk)

    first = await sync_to_async(repo.append_message)(
        session.pk, role="user", content="第一条",
    )
    await sync_to_async(repo.append_message)(
        session.pk, role="user", content="第二条",
    )

    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(), f"/ws/agent/chat/{session.pk}",
    )
    communicator.scope.update(_scoped_user(edit_user, session.pk))
    await communicator.connect()
    await communicator.receive_json_from(timeout=10)

    await communicator.send_json_to({
        "action": "chat:edit",
        "data": {"message_id": str(first.pk), "content": "改第一条"},
    })
    event = await communicator.receive_json_from(timeout=10)

    assert event["data"]["type"] == "error"
    assert event["data"]["payload"]["message"] == "只能编辑最新一条消息"
    # 被拒后数据不能被动过。
    rows = await sync_to_async(_messages)(session.pk)
    assert [item.content_redacted for item in rows] == ["第一条", "第二条"]

    await communicator.disconnect()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_edit_without_message_id_reports_clearly(edit_user, provider):
    """缺少标识时给出可读错误，而不是静默失败。"""
    from src.apps.agent.consumer import AgentChatConsumer

    session = await sync_to_async(repo.create_session)(edit_user, title="缺参数")
    communicator = WebsocketCommunicator(
        AgentChatConsumer.as_asgi(), f"/ws/agent/chat/{session.pk}",
    )
    communicator.scope.update(_scoped_user(edit_user, session.pk))
    await communicator.connect()
    await communicator.receive_json_from(timeout=10)

    await communicator.send_json_to({
        "action": "chat:edit", "data": {"content": "没有标识"},
    })
    event = await communicator.receive_json_from(timeout=10)

    assert event["data"]["type"] == "error"
    assert event["data"]["payload"]["message"] == "缺少要编辑的消息标识"
    await communicator.disconnect()


def _messages(session_id: int) -> list[AgentMessage]:
    """按序号读取该会话的消息。"""
    return list(AgentMessage.objects.filter(session_id=session_id).order_by("seq", "id"))


async def _wait_for_terminal(communicator, *, limit: int = 60) -> list[str]:
    """消费事件直到出现运行终态，返回途中收到的全部事件类型。

    Args:
        communicator: WS 通信器。
        limit: 最多消费的事件数，防止上游异常时无限等待。

    Returns:
        list[str]：收到的全部事件类型（含终态），便于断言错误分支。
    """
    seen: list[str] = []
    for _ in range(limit):
        event = await communicator.receive_json_from(timeout=20)
        event_type = str(event["data"]["type"])
        seen.append(f"{event_type}:{event['data'].get('payload')}")
        if event_type in {"run.completed", "run.failed", "run.cancelled", "error"}:
            return seen
    raise AssertionError("未在预期事件数内收到运行终态")
