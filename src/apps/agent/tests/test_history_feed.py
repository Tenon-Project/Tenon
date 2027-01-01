"""端到端验证历史真的被投喂给模型。

上一条断链的性质是「重建函数不存在也没人调它」：只测重建函数无法防止
再次断链。本文件用**桩模型**在真实 `_stream_run` 链路上捕获
`run_stream` 收到的 `message_history`，断言多轮对话与工具结果都进了
模型输入——模型侧看到的东西才是真正的验收对象。
"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from typing import Any

import pytest

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentSession
from src.apps.agent.services import chat as chat_service
from src.apps.user_manager.models import User


@pytest.fixture
def owner(db) -> User:
    """会话归属用户。"""
    return User.objects.create(
        userName="history_feed_owner", password="x", passwordSalt="salt-feed",
    )


class _StubStream:
    """最小的流式结果桩：只提供 `_stream_run` 用到的两个接口。"""

    def __init__(self, text: str) -> None:
        """持有固定文本。"""
        self._text = text

    async def stream_text(self, delta: bool = True):
        """按给定文本产出一段增量。"""
        yield self._text

    async def get_output(self) -> str:
        """返回最终文本。"""
        return self._text

    def new_messages(self) -> list[object]:
        """本轮新增消息；历史投喂不依赖它，返回空列表。"""
        return []


class _StubAgent:
    """记录 `run_stream` 入参的桩 Agent。"""

    def __init__(self, captured: dict[str, Any]) -> None:
        """持有捕获调用参数的字典。"""
        self._captured = captured

    def run_stream(self, prompt: str, *, deps: Any = None, message_history: Any = None):
        """捕获调用参数并返回一个可用的异步上下文管理器。"""
        self._captured["prompt"] = prompt
        self._captured["message_history"] = list(message_history or [])
        stream = _StubStream("已收到")
        captured = self._captured

        @asynccontextmanager
        async def _ctx():
            """标记已进入上下文并产出桩流式结果。"""
            captured["entered"] = True
            yield stream

        return _ctx()


class _StubConsumer:
    """收集出站事件的 consumer 桩。"""

    def __init__(self, session_id: str) -> None:
        """持有会话标识与事件记录列表。"""
        self.session_id = session_id
        self.events: list[tuple[str, dict[str, object]]] = []

    async def send_envelope(self, event_type: str, payload: dict[str, object] | None = None) -> None:
        """记录一条事件。"""
        self.events.append((event_type, dict(payload or {})))


def _prepare(owner: User, *, messages: list[dict[str, object]]):
    """建会话、写消息并返回（会话, 运行, 消费者）。"""
    session = repo.create_session(owner, title="历史投喂")
    run = repo.create_run(session.pk, user_message="本轮提问")
    for item in messages:
        repo.append_message(
            session.pk,
            role=str(item["role"]),
            content=str(item.get("content") or ""),
            run_id=run.pk,
            tool_calls=item.get("tool_calls"),
            metadata=dict(item.get("metadata") or {}),
        )
    consumer = _StubConsumer(str(session.pk))
    return session, run, consumer


class _StubResolved:
    """供 `_stream_run` 使用的模型解析结果桩。"""

    model = object()
    context_window = 100000
    display_name = "stub-model"


@pytest.mark.django_db(transaction=True)
def test_run_stream_receives_prior_turns(owner: User, monkeypatch) -> None:
    """第二轮运行把上一轮的用户与助手消息交给模型。

    这是「多轮失忆」的直接回归：不传 `message_history` 时断言失败。
    """
    session, run, consumer = _prepare(owner, messages=[
        {"role": "user", "content": "上一轮的问题"},
        {"role": "assistant", "content": "上一轮的回答"},
    ])
    captured: dict[str, Any] = {}

    monkeypatch.setattr(
        chat_service, "_build_profile",
        lambda *_args, **_kwargs: _make_profile(owner, session.pk, run.pk),
    )

    import src.apps.agent.agents as agents_module

    def _fake_build_agent(model, profile, **_kwargs):
        """返回桩 Agent 与画像。"""
        return _StubAgent(captured), profile

    monkeypatch.setattr(agents_module, "build_agent", _fake_build_agent)

    asyncio.run(chat_service._stream_run(
        consumer, owner, str(session.pk), run.pk, _StubResolved(), "本轮提问", "历史投喂",
    ))

    history = captured.get("message_history") or []
    texts = [
        getattr(part, "content", "")
        for message in history
        for part in getattr(message, "parts", [])
    ]
    assert "上一轮的问题" in texts
    assert "上一轮的回答" in texts
    # 本轮 prompt 通过参数传入，历史里不能再出现一遍（否则模型会看到
    # 两个连续的用户发言）。
    assert "本轮提问" not in texts
    assert captured.get("prompt") == "本轮提问"


@pytest.mark.django_db(transaction=True)
def test_run_stream_receives_summary_but_not_folded_originals(owner: User, monkeypatch) -> None:
    """压缩摘要进历史，被折叠的原文不进。"""
    from src.apps.agent.services.compaction import SUMMARY_MARKER, SUMMARY_ROLE

    session, run, consumer = _prepare(owner, messages=[
        {"role": "user", "content": "很早以前的提问"},
        {"role": "assistant", "content": "很早以前的回答"},
    ])
    last_seq = int(repo.list_messages(owner, session.pk)[-1].seq)
    summary = repo.append_message(
        session.pk, role=SUMMARY_ROLE,
        content="接手者摘要：用户要求检查全部节点",
        metadata={SUMMARY_MARKER: True},
    )
    AgentSession.objects.filter(pk=session.pk).update(
        metadata={"compaction_boundary_seq": last_seq, "compaction_summary_message_id": summary.pk},
    )

    captured: dict[str, Any] = {}
    monkeypatch.setattr(
        chat_service, "_build_profile",
        lambda *_args, **_kwargs: _make_profile(owner, session.pk, run.pk),
    )

    import src.apps.agent.agents as agents_module

    monkeypatch.setattr(
        agents_module, "build_agent",
        lambda model, profile, **_kwargs: (_StubAgent(captured), profile),
    )

    asyncio.run(chat_service._stream_run(
        consumer, owner, str(session.pk), run.pk, _StubResolved(), "本轮提问", "历史投喂",
    ))

    history = captured.get("message_history") or []
    texts = [
        getattr(part, "content", "")
        for message in history
        for part in getattr(message, "parts", [])
    ]
    assert any("接手者摘要：用户要求检查全部节点" in text for text in texts)
    assert "很早以前的提问" not in texts
    assert "很早以前的回答" not in texts


def _make_profile(owner: User, session_id: int, run_id: int):
    """构造最小可用画像，避免测试依赖真实权限查询。"""
    from src.apps.agent.agents import AgentProfile
    from src.apps.agent.tools.modes import PermissionMode

    return AgentProfile.of(
        username=str(owner.userName or ""),
        mode=PermissionMode.ACCEPT_EDITS,
        user=owner,
        user_id=int(owner.pk),
        session_id=int(session_id),
        run_id=int(run_id),
    )

