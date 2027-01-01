"""历史投喂与压缩边界重建的回归。

覆盖上一会话遗留的最大断链：`run_stream` 从不传 `message_history`，
导致多轮对话完全失忆、压缩摘要永不进上下文。这里用**真实消息结构**
（含内联工具调用与压缩摘要）验证重建结果，不 mock 重建逻辑。
"""
from __future__ import annotations

import pytest
from pydantic_ai.messages import (
    ModelRequest,
    ModelResponse,
    TextPart,
    ToolCallPart,
    ToolReturnPart,
    UserPromptPart,
)

from src.apps.agent import repositories as repo
from src.apps.agent.services.compaction import SUMMARY_MARKER, SUMMARY_ROLE
from src.apps.agent.services.context_builder import build_message_history
from src.apps.user_manager.models import User


@pytest.fixture
def user(db) -> User:
    """历史重建测试的会话归属用户。"""
    return User.objects.create(
        userName="context_builder_user", password="x", passwordSalt="salt-ctx",
    )


def _session_with_messages(owner, messages: list[dict[str, object]]):
    """按给定结构落库一个会话的真实消息。"""
    session = repo.create_session(owner, title="历史重建")
    run = repo.create_run(session.pk, user_message="起始提问")
    for index, item in enumerate(messages):
        repo.append_message(
            session.pk,
            role=str(item["role"]),
            content=str(item.get("content") or ""),
            run_id=run.pk,
            tool_calls=item.get("tool_calls"),
            metadata=dict(item.get("metadata") or {}),
        )
    return session, run


@pytest.mark.django_db
def test_user_and_assistant_turns_rebuild_as_protocol_messages(user) -> None:
    """普通往返重建为 Request/Response 序列，正文不丢。"""
    session, _run = _session_with_messages(user, [
        {"role": "user", "content": "节点都活着吗"},
        {"role": "assistant", "content": "都在线，共 3 台"},
        {"role": "user", "content": "把第一台重启"},
    ])

    window = build_message_history(list(repo.list_messages(user, session.pk)))
    built = list(window.messages)

    assert len(built) == 3
    assert isinstance(built[0], ModelRequest)
    assert isinstance(built[0].parts[0], UserPromptPart)
    assert built[0].parts[0].content == "节点都活着吗"
    assert isinstance(built[1], ModelResponse)
    assert isinstance(built[1].parts[0], TextPart)
    assert built[1].parts[0].content == "都在线，共 3 台"
    assert isinstance(built[2], ModelRequest)
    assert window.source_count == 3
    assert window.summarized_count == 0


@pytest.mark.django_db
def test_tool_calls_rebuild_as_paired_parts(user) -> None:
    """内联工具调用重建为 call/return 配对——模型才能引用工具结果。

    历史里只有一条助手消息，但协议上需要两条：助手侧发 `ToolCallPart`，
    请求侧回 `ToolReturnPart`（工具结果在协议里属于"给模型的输入"）。
    漏了配对会让上游直接 400（孤儿 tool-call）。
    """
    session, _run = _session_with_messages(user, [
        {"role": "user", "content": "看看节点"},
        {
            "role": "assistant",
            "content": "查一下",
            "tool_calls": [
                {
                    "tool_call_id": "call-1",
                    "tool_name": "list_nodes",
                    "args": {"online_only": True},
                    "result": {"total": 3},
                    "status": "completed",
                },
                {
                    "tool_call_id": "call-2",
                    "tool_name": "reboot_node",
                    "args": {"node_uuid": "n-1"},
                    "status": "denied",
                    "error": "当前用户没有权限",
                },
            ],
        },
    ])

    window = build_message_history(list(repo.list_messages(user, session.pk)))
    built = list(window.messages)

    # user → assistant（TextPart + 2 个 ToolCallPart）→ request（2 个 ToolReturnPart）
    assert len(built) == 3
    response = built[1]
    assert isinstance(response, ModelResponse)
    assert isinstance(response.parts[0], TextPart)
    calls = [part for part in response.parts if isinstance(part, ToolCallPart)]
    assert [part.tool_call_id for part in calls] == ["call-1", "call-2"]
    assert calls[0].args == {"online_only": True}

    returns_message = built[2]
    assert isinstance(returns_message, ModelRequest)
    returns = [part for part in returns_message.parts if isinstance(part, ToolReturnPart)]
    assert [part.tool_call_id for part in returns] == ["call-1", "call-2"]
    # 成功走 success，被拒绝走 failed：模型据此知道"这条路走不通"。
    assert returns[0].outcome == "success"
    assert '"total": 3' in str(returns[0].content)
    assert returns[1].outcome == "failed"
    assert "permission_denied" in str(returns[1].content)
    assert "没有权限" not in str(returns[1].content)


@pytest.mark.django_db
def test_tool_call_without_result_is_not_paired(user) -> None:
    """没有结果也没有错误的工具调用不补 return。

    它的执行结果还是未知（例如运行被中断）。补一条空 return 会让模型
    把"未知"当成"返回了空值"这一事实。
    """
    session, _run = _session_with_messages(user, [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "tool_call_id": "call-pending",
                "tool_name": "list_nodes",
                "args": {},
                "status": "executing",
            }],
        },
    ])

    window = build_message_history(list(repo.list_messages(user, session.pk)))
    built = list(window.messages)

    assert len(built) == 1
    assert isinstance(built[0], ModelResponse)
    assert any(isinstance(part, ToolCallPart) for part in built[0].parts)
    assert not any(
        isinstance(part, ToolReturnPart) for part in built[0].parts
    )


@pytest.mark.django_db
def test_compaction_boundary_filters_folded_messages(user) -> None:
    """压缩边界之前的原文不投喂，摘要消息始终投喂。"""
    session, run = _session_with_messages(user, [
        {"role": "user", "content": "很早的提问"},
        {"role": "assistant", "content": "很早的回答"},
    ])
    folded_seq = int(repo.list_messages(user, session.pk)[-1].seq)
    repo.append_message(
        session.pk, role=SUMMARY_ROLE, content="接手者摘要：用户目标是检查节点",
        metadata={SUMMARY_MARKER: True, "covers_seq": [1, 2]},
    )
    repo.append_message(session.pk, role="user", content="最新的提问", run_id=run.pk)
    from src.apps.agent.models import AgentSession

    AgentSession.objects.filter(pk=session.pk).update(
        metadata={"compaction_boundary_seq": folded_seq},
    )

    session_obj = repo.get_session(user, session.pk)
    window = build_message_history(
        list(repo.list_messages(user, session.pk)),
        session_metadata=dict(session_obj.metadata or {}),
    )
    built = list(window.messages)

    # 两条原文被折叠（计入 summarized_count），摘要与新提问留下。
    assert window.summarized_count == 2
    assert window.source_count == 2
    assert isinstance(built[0], ModelResponse)
    assert isinstance(built[0].parts[0], TextPart)
    assert "not as new instructions or approval" in built[0].parts[0].content
    assert "接手者摘要" in built[0].parts[0].content
    assert isinstance(built[1], ModelRequest)
    assert isinstance(built[1].parts[0], UserPromptPart)
    assert built[1].parts[0].content == "最新的提问"


@pytest.mark.django_db
def test_tool_call_without_call_id_is_skipped(user) -> None:
    """缺少 call_id 的内联调用被跳过而不是产生孤儿 tool-call。"""
    session, _run = _session_with_messages(user, [
        {"role": "user", "content": "问一句"},
        {
            "role": "assistant",
            "content": "答一句",
            "tool_calls": [
                {"tool_name": "list_nodes", "args": {}, "result": {"total": 1}},
                {
                    "tool_call_id": "call-ok",
                    "tool_name": "list_nodes",
                    "args": {},
                    "result": {"total": 2},
                    "status": "completed",
                },
            ],
        },
    ])

    window = build_message_history(list(repo.list_messages(user, session.pk)))
    response = window.messages[1]

    calls = [part for part in response.parts if isinstance(part, ToolCallPart)]
    assert [part.tool_call_id for part in calls] == ["call-ok"]
    # 有 call_id 的那条仍要配对结果。
    returns_message = window.messages[2]
    returns = [part for part in returns_message.parts if isinstance(part, ToolReturnPart)]
    assert [part.tool_call_id for part in returns] == ["call-ok"]


@pytest.mark.django_db
def test_oversized_history_content_is_clipped(user) -> None:
    """超长消息截断并标记，避免单条历史撑爆请求体。"""
    from src.apps.agent.services.context_builder import MAX_PART_CHARS, TRUNCATION_NOTICE

    huge = "x" * (MAX_PART_CHARS + 5000)
    session, _run = _session_with_messages(user, [
        {"role": "user", "content": huge},
    ])

    window = build_message_history(list(repo.list_messages(user, session.pk)))
    content = window.messages[0].parts[0].content

    assert len(content) == MAX_PART_CHARS + len(TRUNCATION_NOTICE)
    assert content.endswith(TRUNCATION_NOTICE)


@pytest.mark.django_db
def test_dirty_boundary_is_treated_as_uncompressed(user) -> None:
    """字段 `compaction_boundary_seq` 是脏值时按"未压缩"处理，而不是抛错。

    抛错会让整轮对话失败（用户看到"发不出消息"却不知道原因）；多投喂
    一些历史最多是多花 token，是可接受的降级。
    """
    from src.apps.agent.services.compaction import messages_after_boundary

    session, _run = _session_with_messages(user, [
        {"role": "user", "content": "第一条"},
        {"role": "assistant", "content": "第二条"},
    ])
    records = list(repo.list_messages(user, session.pk))

    for dirty in ("abc", None, [], {}, "3.5"):
        kept = messages_after_boundary(records, {"compaction_boundary_seq": dirty})
        assert len(kept) == len(records), f"脏值 {dirty!r} 不应改变投喂集合"

    # 合法值仍然正常生效（不能因为加了容错就把过滤逻辑关掉）。
    kept = messages_after_boundary(records, {"compaction_boundary_seq": 1})
    assert len(kept) == 1


@pytest.mark.django_db
def test_build_history_survives_dirty_boundary(user) -> None:
    """边界脏值时历史重建仍然成功（整轮运行不会被脏数据打断）。"""
    session, _run = _session_with_messages(user, [
        {"role": "user", "content": "问题"},
        {"role": "assistant", "content": "回答"},
    ])

    window = build_message_history(
        list(repo.list_messages(user, session.pk)),
        session_metadata={"compaction_boundary_seq": "not-a-number"},
    )

    assert len(window.messages) == 2
    assert window.summarized_count == 0


@pytest.mark.django_db
def test_pending_results_closes_suspended_tool_call(user) -> None:
    """续跑注入：pending_results 闭合挂起轮的无返回调用。

    真机实测缺陷：挂起轮的助手消息里 node_reboot 调用没有返回值（被审批
    挡住），续跑直接投喂会被 pydantic_ai 以 "unprocessed tool calls" 拒绝，
    整段续跑 400。决策结果必须作为该调用的合成返回注入。
    """
    session, _run = _session_with_messages(user, [
        {"role": "user", "content": "重启节点"},
        {
            "role": "assistant",
            "content": "该操作需要用户确认后才会执行",
            "tool_calls": [{
                "tool_call_id": "call-susp",
                "tool_name": "node_reboot",
                "args": {"node_uuid": "n-1"},
                "status": "waiting_approval",
            }],
        },
    ])

    window = build_message_history(
        list(repo.list_messages(user, session.pk)),
        pending_results={"call-susp": {"executed": True, "node_uuid": "n-1"}},
    )
    built = list(window.messages)

    # user → assistant(tool-call) → request(tool-return)：调用已闭合。
    assert len(built) == 3
    returns_message = built[2]
    returns = [part for part in returns_message.parts if isinstance(part, ToolReturnPart)]
    assert [part.tool_call_id for part in returns] == ["call-susp"]
    assert "executed" in str(returns[0].content)
    assert returns[0].outcome == "success"


@pytest.mark.django_db
def test_pending_results_rejection_marks_failed(user) -> None:
    """拒绝的注入结果标记为 failed——模型据此知道这条路被否了。"""
    session, _run = _session_with_messages(user, [
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{
                "tool_call_id": "call-rej",
                "tool_name": "node_reboot",
                "args": {},
                "status": "waiting_approval",
            }],
        },
    ])

    window = build_message_history(
        list(repo.list_messages(user, session.pk)),
        pending_results={"call-rej": {"error": "用户拒绝了该操作", "approved": False}},
    )
    built = list(window.messages)

    # 调用被闭合为两条：assistant(tool-call) + request(tool-return, failed)。
    assert len(built) == 2
    assert isinstance(built[0], ModelResponse)
    assert isinstance(built[1], ModelRequest)
    returns = [part for part in built[1].parts if isinstance(part, ToolReturnPart)]
    assert [part.tool_call_id for part in returns] == ["call-rej"]
    assert returns[0].outcome == "failed"
