"""失败回复的持久化、事务与历史恢复回归。"""
from __future__ import annotations

from unittest.mock import AsyncMock, patch
from collections.abc import Mapping

from channels.db import database_sync_to_async

import pytest
from rest_framework.test import APIClient

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage, RunStatus
from src.apps.agent.services.run_failure import record_run_failure
from src.apps.agent.services.chat import _stream_run
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes
from src.util.jwtUtils import generate_access_token


@pytest.fixture
def owner(db) -> User:
    """拥有 Agent 权限的普通会话用户。"""
    user = User.objects.create(userName="failure_owner", password="x", passwordSalt="failure_owner")
    grant_user_codes(user, "useAgent", group_key="failure_member", group_name="失败恢复测试成员")
    invalidate_user_permissions(user.id)
    return user


def test_failure_restores_one_error_and_partial_reply(owner: User) -> None:
    """真实消息 API 在新请求中恢复部分正文及唯一失败元数据。"""
    session = repo.create_session(owner)
    run = repo.create_run(session.pk, user_message="检查节点")
    repo.append_message(session.pk, role="user", content="检查节点", run_id=run.pk)
    receipt = record_run_failure(run.pk, error="status_code: 503", response="已检查一个节点。")
    assert receipt is not None
    # 回执序号就是落库消息的序号：客户端按它推进重放水位。
    assert receipt.sequence > 0
    assert record_run_failure(run.pk, error="status_code: 503", response="重复") is None
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(owner.id, owner.userName)}")
    response = client.get(f"/api/agent/sessions/{session.pk}/messages")
    assert response.status_code == 200, response.content
    messages = response.json()["data"]["list"]
    replies = [item for item in messages if item["role"] == "assistant"]
    assert len(replies) == 1
    assert replies[0]["content"] == "已检查一个节点。"
    assert replies[0]["metadata"]["run_error"] == "status_code: 503"
    assert replies[0]["metadata"]["run_status"] == "failed"
    assert replies[0]["run_id"] == str(run.pk)
    assert AgentMessage.objects.filter(run=run, role="assistant").count() == 1
    run.refresh_from_db()
    assert run.status == RunStatus.FAILED
    assert run.error_message == "status_code: 503"


def test_failure_transaction_rolls_back(owner: User) -> None:
    """消息写入失败时，运行状态和新增消息一起回滚。"""
    session = repo.create_session(owner)
    run = repo.create_run(session.pk)
    with patch("src.apps.agent.services.run_failure.repo.append_message", side_effect=RuntimeError("database unavailable")):
        with pytest.raises(RuntimeError):
            record_run_failure(run.pk, error="upstream failed", response="部分正文")
    run.refresh_from_db()
    assert run.status == RunStatus.RUNNING
    assert not AgentMessage.objects.filter(run=run).exists()


@pytest.mark.parametrize("status", [RunStatus.COMPLETED, RunStatus.CANCELLED])
def test_failure_does_not_overwrite_terminal_run(owner: User, status: str) -> None:
    """终态送达异常不能把已完成或已取消的运行改为失败。"""
    session = repo.create_session(owner)
    run = repo.create_run(session.pk)
    if status == RunStatus.COMPLETED:
        repo.complete_run(run.pk, token_usage={"context": {"current_tokens": 10}})
    else:
        repo.cancel_run(run.pk)
    assert record_run_failure(run.pk, error="delivery failed") is None
    run.refresh_from_db()
    assert run.status == status
    assert not AgentMessage.objects.filter(run=run).exists()


def test_failure_persists_tool_calls_and_segments(owner: User) -> None:
    """失败前已完成的工具调用与正文切段随失败消息落库。

    实时流里用户已经看到过这些工具卡；失败路径不落，刷新后历史投影
    会把它们整段丢掉——与成功/取消路径不一致。
    """
    session = repo.create_session(owner)
    run = repo.create_run(session.pk)
    tool_calls = [{
        "tool_call_id": "call-1",
        "tool_name": "node_list",
        "status": "completed",
        "args": {"online_only": False},
        "result": {"total": 3},
        "risk_level": "read",
    }]
    receipt = record_run_failure(
        run.pk, error="upstream 502", response="先查一下。共 3 个节点。",
        tool_calls=tool_calls, text_segments=["先查一下。", "共 3 个节点。"],
    )
    assert receipt is not None

    message = AgentMessage.objects.filter(run=run, role="assistant").get()
    assert message.tool_calls == tool_calls
    assert message.metadata["run_status"] == "failed"
    assert message.metadata["text_segments"] == ["先查一下。", "共 3 个节点。"]


class DisconnectedConsumer:
    """模拟已经断开的原始会话连接。"""

    async def send_envelope(self, event_type: str, payload: Mapping[str, object]) -> None:
        """连接关闭后终态无法直发。"""
        raise RuntimeError("socket closed")


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_failure_broadcast_survives_disconnected_original_consumer(owner: User) -> None:
    """原连接关闭不阻止其他连接收到失败，错误历史在投递前落库。"""
    session = await database_sync_to_async(repo.create_session)(owner)
    run = await database_sync_to_async(repo.create_run)(session.pk)
    broadcast = AsyncMock()
    with patch("src.apps.agent.services.chat._maybe_auto_compact", new=AsyncMock(side_effect=RuntimeError("model unavailable"))), patch("src.apps.agent.services.chat._broadcast_session_event", new=broadcast), patch("src.apps.agent.services.chat._mark_run_finished") as finished:
        await _stream_run(DisconnectedConsumer(), owner, str(session.pk), run.pk, object(), "检查节点")
    message = await database_sync_to_async(AgentMessage.objects.get)(run=run, role="assistant")
    assert message.metadata["run_status"] == "failed"
    assert message.metadata["run_error"] == "model unavailable"
    broadcast.assert_awaited_once()
    assert broadcast.call_args.args[1] == "run.failed"
    assert broadcast.call_args.args[2]["seq"] == message.seq
    finished.assert_called_once_with(str(session.pk))
