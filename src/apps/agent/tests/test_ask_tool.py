"""向用户提问工具测试。

核心验证：
1. **超时不瞎猜**：没人回答时返回 `answered=False`，而不是拿空答案继续
2. **跨线程唤醒可用**：答案由 WS 线程填入，等待在工具线程——线程事件
   必须真的能唤醒（用 `asyncio.Event` 会静默失败）
3. **缺答的问题被标出**：不静默补默认值
4. **结构约束**：问题数/选项数上限、id 不重复、空问题拒绝
"""
from __future__ import annotations

import asyncio
import threading

import pytest

from src.apps.agent.tools import ask
from src.apps.agent.tools.base import ToolContext
from src.apps.agent.tools.ask import ASK_TOOLS, ask_user, resolve_answer


@pytest.fixture(autouse=True)
def clean_pending():
    """每个用例前后清空等待表。"""
    ask._pending.clear()
    yield
    ask._pending.clear()


@pytest.fixture
def session_factory(db):
    """创建真实会话的工厂。

    `AgentQuestion.session` 是真外键，硬编码 session_id 会撞
    `FOREIGN KEY constraint failed`——这正是"落库失败"路径要避免的：
    只在测试里伪造 id 会让真实外键约束永远不被验证。
    """
    from src.apps.agent import repositories as repo
    from src.apps.user_manager.models import User

    created: list = []

    def _make(index: int = 1):
        """建一个用户与会话，返回 session_id。"""
        user = User.objects.create(
            userName=f"ask_user_{index}", password="x", passwordSalt=f"salt-ask-{index}",
        )
        session = repo.create_session(user, title=f"提问会话 {index}")
        created.append((user, session))
        return int(session.pk), user

    return _make


def _context(session_id=1) -> ToolContext:
    """构造带会话的上下文。"""
    return ToolContext(user=None, user_id=0, session_id=session_id)


def test_empty_questions_rejected():
    """没有问题可问时明确报错。"""
    with pytest.raises(ValueError, match="至少 1 个问题"):
        asyncio.run(ask_user(_context(), []))


def test_missing_question_text_rejected():
    """缺少 question 文本时拒绝。"""
    with pytest.raises(ValueError, match="缺少 question"):
        asyncio.run(ask_user(_context(), [{"id": "q1"}]))


def test_duplicate_ids_rejected():
    """问题 id 重复会让回答无法对应到问题。"""
    with pytest.raises(ValueError, match="id 重复"):
        asyncio.run(ask_user(_context(), [
            {"id": "q1", "question": "A"},
            {"id": "q1", "question": "B"},
        ]))


def test_too_many_questions_rejected():
    """超过上限拒绝：输入界面装不下更多。"""
    with pytest.raises(ValueError, match="最多提问"):
        asyncio.run(ask_user(_context(), [
            {"id": f"q{index}", "question": f"问题 {index}"}
            for index in range(ask.MAX_QUESTIONS + 1)
        ]))


def test_too_many_options_rejected():
    """选项超过上限拒绝。"""
    with pytest.raises(ValueError, match="选项超过"):
        asyncio.run(ask_user(_context(), [{
            "id": "q1",
            "question": "选哪个",
            "options": [{"label": f"选项{index}"} for index in range(ask.MAX_OPTIONS + 1)],
        }]))


def test_auto_generated_ids():
    """未给 id 时自动生成，不要求模型必须填。"""
    questions = ask._validate_questions([
        {"question": "A"},
        {"question": "B"},
    ])

    assert [item["id"] for item in questions] == ["q1", "q2"]


def test_header_is_truncated():
    """超长 header 被截断到 40 字符（标签空间有限）。"""
    questions = ask._validate_questions([
        {"id": "q1", "question": "A", "header": "x" * 100},
    ])

    assert len(questions[0]["header"]) == 40


def test_timeout_returns_not_answered():
    """超时返回 answered=False，不返回空答案。

    返回空答案会让模型以为"用户什么都没选"而继续瞎猜。
    """
    result = asyncio.run(ask_user(
        _context(), [{"id": "q1", "question": "选哪个"}], timeout_seconds=0.1,
    ))

    assert result["answered"] is False
    assert "超时" in str(result["reason"])
    assert result["questions"][0]["id"] == "q1"


def test_answer_wakes_waiter_across_threads():
    """答案由另一个线程填入时能唤醒等待方。

    工具 handler 跑在独立线程，WS 命令在事件循环线程；用 `asyncio.Event`
    会静默失败（不能跨线程 set）。这里用线程事件 + to_thread 验证。
    """
    answered: dict = {}

    def _answer_later() -> None:
        """等一小会儿后从另一个线程填入答案。"""
        import time

        time.sleep(0.2)
        for _ in range(50):
            if ask._pending:
                break
            time.sleep(0.01)
        request_id = next(iter(ask._pending))
        resolve_answer(request_id, {"q1": "重启 node-a"})
        answered["request_id"] = request_id

    worker = threading.Thread(target=_answer_later)
    worker.start()
    try:
        result = asyncio.run(ask_user(
            _context(), [{"id": "q1", "question": "选哪个"}], timeout_seconds=5,
        ))
    finally:
        worker.join(timeout=5)

    assert result["answered"] is True
    assert result["answers"] == {"q1": "重启 node-a"}
    assert result["request_id"] == answered["request_id"]


def test_unanswered_questions_are_reported():
    """只有部分问题被回答时，缺答的问题明确标出。"""
    def _answer_partially() -> None:
        """只回答第一个问题。"""
        import time

        time.sleep(0.2)
        for _ in range(50):
            if ask._pending:
                break
            time.sleep(0.01)
        request_id = next(iter(ask._pending))
        resolve_answer(request_id, {"q1": "选了"})

    worker = threading.Thread(target=_answer_partially)
    worker.start()
    try:
        result = asyncio.run(ask_user(
            _context(),
            [
                {"id": "q1", "question": "A"},
                {"id": "q2", "question": "B"},
            ],
            timeout_seconds=5,
        ))
    finally:
        worker.join(timeout=5)

    assert result["answered"] is True
    assert result["answers"] == {"q1": "选了"}
    assert result["unanswered"] == ["q2"]


def test_pending_entry_is_cleaned_after_timeout():
    """超时后清理等待表，避免长进程里字典无限增长。"""
    asyncio.run(ask_user(
        _context(), [{"id": "q1", "question": "A"}], timeout_seconds=0.05,
    ))

    assert ask._pending == {}


@pytest.mark.django_db(transaction=True)
def test_resolve_unknown_request_returns_not_delivered():
    """未知 request_id 返回未投递，不抛异常。

    需要数据库标记：`resolve_answer` 会先尝试把答案当异步提问落库，
    表不可访问时退化为阻塞路径——因此这里要给 DB 权限才能测到真实行为。
    """
    outcome = resolve_answer("never-asked", {"q1": "x"})

    assert outcome["delivered"] is False


def test_ask_without_session_returns_not_answered():
    """没有会话上下文时无法提问，明确返回而非静默挂起。"""
    result = asyncio.run(ask_user(
        ToolContext(user=None, user_id=0, session_id=None),
        [{"id": "q1", "question": "A"}],
    ))

    assert result["answered"] is False
    assert "没有会话" in str(result["reason"])


def test_ask_tool_is_read_level_and_plan_allowed():
    """提问本身没有副作用，因此是只读级且计划模式可用。

    计划模式更需要它：出方案前先问清目标节点是哪个。
    """
    spec = ASK_TOOLS[0]

    assert spec.name == "ask_user"
    assert spec.risk_level.value == "read"
    assert spec.plan_mode_allowed is True


def test_ask_tool_timeout_covers_its_own_wait():
    """工具超时必须大于内部等待，否则外层先超时会永远拿不到答案。"""
    spec = ASK_TOOLS[0]

    assert spec.timeout_seconds > ask.ANSWER_TIMEOUT_SECONDS


@pytest.mark.django_db(transaction=True)
def test_deferred_question_returns_immediately_with_assumption():
    """异步提问立即返回，并给出先行假设。

    这是用户要求的核心行为：「无论用户是否回答，都先做」。返回里必须带
    `assumed_answer` 让模型知道自己先假设了什么，否则它无从在用户改口时
    定位要修正哪一处。
    """
    result = asyncio.run(ask_user(
        _context(),
        [{
            "id": "timeout",
            "question": "超时设多少",
            "options": [{"label": "30 秒"}, {"label": "60 秒"}],
        }],
        deferred=True,
    ))

    assert result["answered"] is False
    assert result["deferred"] is True
    assert result["assumed_answer"] == {"timeout": "30 秒"}
    assert "不是用户决定或审批" in str(result["note"])
    assert "仅在已授权范围内" in str(result["note"])


@pytest.mark.django_db(transaction=True)
def test_deferred_question_without_options_has_empty_assumption():
    """无选项的异步提问不给假设——由模型自己在 note 基础上决定。"""
    result = asyncio.run(ask_user(
        _context(), [{"id": "q1", "question": "还有什么要注意的"}], deferred=True,
    ))

    assert result["assumed_answer"] == {"q1": ""}


@pytest.mark.django_db(transaction=True)
def test_deferred_answer_is_persisted(session_factory):
    """异步提问的答案落库，供后续 run 读取。

    答案可能几小时后才到，那时原 run 已结束——只有落库能让 Agent 在下一轮
    看到"用户当时怎么答的"。
    """
    session_id, _user = session_factory(1)
    result = asyncio.run(ask_user(
        _context(session_id=session_id),
        [{"id": "q1", "question": "选哪个", "options": [{"label": "A"}, {"label": "B"}]}],
        deferred=True,
    ))
    request_id = result["request_id"]

    outcome = resolve_answer(request_id, {"q1": "B"})

    assert outcome["delivered"] is True
    assert outcome["mode"] == "deferred"
    from src.apps.agent.models import AgentQuestion, QuestionStatus
    record = AgentQuestion.objects.get(request_id=request_id)
    assert record.status == QuestionStatus.ANSWERED
    assert record.answers == {"q1": "B"}
    assert record.answered_at is not None


@pytest.mark.django_db(transaction=True)
def test_pending_answers_returns_unconsumed_deferred_answers(session_factory):
    """待消费答案能被下一轮读到。"""
    from src.apps.agent.models import AgentQuestion
    from src.apps.agent.tools.ask import pending_answers

    session_id, _user = session_factory(2)
    result = asyncio.run(ask_user(
        _context(session_id=session_id),
        [{"id": "q1", "question": "选哪个", "options": [{"label": "A"}]}],
        deferred=True,
    ))
    resolve_answer(result["request_id"], {"q1": "选 A"})

    pending = pending_answers(session_id)

    assert result["request_id"] in pending
    assert pending[result["request_id"]] == {"q1": "选 A"}
    assert AgentQuestion.objects.filter(request_id=result["request_id"]).exists()


@pytest.mark.django_db(transaction=True)
def test_consumed_answers_are_not_returned_again(session_factory):
    """领取即消费：第二次领取为空，同一答案不会被重复采纳。

    领取用条件更新（未消费 → 已消费）实现原子性：并发两个 run 领取同一
    答案时只有一个命中，避免"同一条用户回答被重复注入两次"。
    """
    from src.apps.agent.tools.ask import pending_answers

    session_id, _user = session_factory(3)
    result = asyncio.run(ask_user(
        _context(session_id=session_id),
        [{"id": "q1", "question": "选哪个", "options": [{"label": "A"}]}],
        deferred=True,
    ))
    resolve_answer(result["request_id"], {"q1": "选 A"})

    first = pending_answers(session_id)
    second = pending_answers(session_id)

    assert first == {result["request_id"]: {"q1": "选 A"}}
    assert second == {}


@pytest.mark.django_db(transaction=True)
def test_deferred_answers_are_scoped_per_session(session_factory):
    """异步答案按会话隔离，不会串到别的会话。"""
    from src.apps.agent.tools.ask import pending_answers

    session_id, _user = session_factory(4)
    other_id, _other = session_factory(5)
    result = asyncio.run(ask_user(
        _context(session_id=session_id),
        [{"id": "q1", "question": "选哪个", "options": [{"label": "A"}]}],
        deferred=True,
    ))
    resolve_answer(result["request_id"], {"q1": "选 A"})

    assert pending_answers(session_id=other_id) == {}


@pytest.mark.django_db(transaction=True)
def test_blocking_question_is_recorded_for_audit(session_factory):
    """阻塞提问也落库（审计用：谁在何时问了什么）。"""
    session_id, _user = session_factory(6)
    asyncio.run(ask_user(
        _context(session_id=session_id),
        [{"id": "q1", "question": "A"}],
        timeout_seconds=0.05,
    ))

    from src.apps.agent.models import AgentQuestion, QuestionStatus
    record = AgentQuestion.objects.filter(session_id=session_id).first()
    assert record is not None
    assert record.deferred is False
    # 超时的阻塞提问被标记为过期，不留永久 pending。
    assert record.status == QuestionStatus.EXPIRED


@pytest.mark.django_db(transaction=True)
def test_deferred_tool_passes_flag(session_factory):
    """工具层能把 deferred 标志传下去。"""
    session_id, _user = session_factory(7)
    spec = ASK_TOOLS[0]

    result = spec.handler(
        {
            "questions": [{"id": "q1", "question": "选哪个", "options": [{"label": "A"}]}],
            "deferred": True,
        },
        _context(session_id=session_id),
    )

    assert result["deferred"] is True
