"""工具实时事件与正文切段的单元测试。

覆盖缺陷三的两条核心链路：
- 工具执行路径（`_invoke`）必须在调用**开始**与**结束**各发一条实时事件，
  两者用同一 `call_id` 串联，落库记录带 `started_at`；
- `_TextSegmentTracker` 按工具开始处的正文偏移切段，供历史投影把工具卡
  放回被调用的位置（而不是全挤在正文末尾）。

不依赖真实上游：RunContext 用桩对象替代，事件出口用记录函数替代。
"""
from __future__ import annotations

from types import SimpleNamespace
from typing import Mapping

import pytest

from src.apps.agent.agents import (
    AgentProfile,
    _make_tool_function,
)
from src.apps.agent.contracts import EventType
from src.apps.agent.services.chat import _TextSegmentTracker
from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.user_manager.models import User


def _spec(name: str = "echo") -> ToolSpec:
    """一个只读、无审批、无权限要求的桩工具。"""

    def handler(args: Mapping[str, object], context) -> Mapping[str, object]:
        """原样回显入参的桩 handler。"""
        return {"echo": dict(args)}

    return ToolSpec(
        name=name,
        description="测试",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ,
        handler=handler,
    )


@pytest.fixture
def actor(transactional_db) -> User:
    """工具执行主体：宿主统一资源门禁要求真实且未禁用的用户行。"""
    return User.objects.create(userName="tool-events-tester", password="x", passwordSalt="x")


def _profile(actor: User, event_sink=None) -> AgentProfile:
    """构造一个 plan 档画像，执行主体为真实用户（桩工具不查业务表）。"""
    return AgentProfile.of(
        username=actor.userName,
        user=actor,
        user_id=actor.pk,
        is_superuser=False,
        mode="plan",
        event_sink=event_sink,
    )


def _run_context(profile: AgentProfile, tool_call_id: str = "call-1") -> SimpleNamespace:
    """桩 RunContext：`_invoke` 只读 `deps` 与 `tool_call_id`。"""
    return SimpleNamespace(deps=profile, tool_call_id=tool_call_id)


def _recording_sink() -> list[tuple[str, Mapping[str, object]]]:
    """事件出口记录器：返回 (事件类型, 载荷) 列表的闭包。"""
    recorded: list[tuple[str, Mapping[str, object]]] = []

    async def sink(event_type: str, payload: Mapping[str, object]) -> None:
        """把事件追加进记录列表。"""
        recorded.append((event_type, payload))

    return recorded, sink


def test_tracker_no_tools_returns_none() -> None:
    """没有工具调用的回答不切段（不写 metadata）。"""
    tracker = _TextSegmentTracker()
    tracker.advance_text("整段回答")
    assert tracker.split("整段回答") is None


def test_tracker_splits_at_tool_starts() -> None:
    """按工具开始处的正文偏移切段：段与工具数对应。"""
    tracker = _TextSegmentTracker()
    tracker.advance_text("先查一下。")
    tracker.note_tool_start()
    tracker.advance_text("查到了，共 3 个节点。")
    tracker.note_tool_start()
    tracker.advance_text("结论如上。")

    full = "先查一下。查到了，共 3 个节点。结论如上。"
    assert tracker.split(full) == ["先查一下。", "查到了，共 3 个节点。", "结论如上。"]


def test_tracker_keeps_zero_offset_boundaries() -> None:
    """工具在正文开始前调用（偏移 0）时边界保留：首段为空串。

    这是「刷新后工具卡堆到正文末尾」的根因场景——旧实现把偏移 0 过滤掉
    返回 None，历史投影没有位置信息，只能把工具卡排在整块正文之后。
    新语义下每个工具调用贡献一个边界，空段编码了「工具在正文前」。
    """
    tracker = _TextSegmentTracker()
    tracker.note_tool_start()  # 偏移 0：正文还没开始
    tracker.advance_text("回答")

    assert tracker.split("回答") == ["", "回答"]


def test_tracker_clips_out_of_range_boundaries() -> None:
    """越界偏移被夹取到合法端点：不崩溃、不丢段，段数仍等于工具数 + 1。"""
    tracker = _TextSegmentTracker()
    tracker.note_tool_start()  # 偏移 0：正文还没开始
    tracker.advance_text("回答")
    tracker.tool_offsets.append(999)  # 越界：夹取到正文末尾

    # 两个边界 → 三段：正文前（空）、正文、正文后（空）。
    assert tracker.split("回答") == ["", "回答", ""]


def test_tracker_keeps_duplicate_zero_boundaries() -> None:
    """同一偏移的多次调用不去重：段数恒等于工具数 + 1。

    两个只读工具都在正文开始前并发触发（偏移都是 0），它们是两次独立
    调用、两张卡。若合并成一个边界，段数变成 2，前端按段序插第二张卡
    时会插到正文之后。
    """
    tracker = _TextSegmentTracker()
    tracker.note_tool_start()  # 工具 A，偏移 0
    tracker.note_tool_start()  # 工具 B，偏移 0
    tracker.advance_text("整段回答")

    assert tracker.split("整段回答") == ["", "", "整段回答"]


def test_tracker_clips_to_valid_boundaries() -> None:
    """有效偏移正常切段，越界偏移被夹取丢弃，不产生空段或崩溃。"""
    tracker = _TextSegmentTracker()
    tracker.advance_text("前半")
    tracker.note_tool_start()  # 偏移 2：有效
    tracker.advance_text("后半")
    tracker.tool_offsets.append(999)  # 越界：夹取到末尾

    assert tracker.split("前半后半") == ["前半", "后半", ""]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_invoke_emits_started_and_finished_with_same_call_id(actor: User) -> None:
    """工具开始与结束各发一条事件，call_id 一致、状态正确、结果带回。"""
    recorded, sink = _recording_sink()
    profile = _profile(actor, event_sink=sink)
    invoke = _make_tool_function(_spec())

    result = await invoke(_run_context(profile, tool_call_id="call-42"), q="x")

    assert result["echo"] == {"q": "x"}
    assert [event for event, _ in recorded] == [
        EventType.TOOL_CALL_STARTED,
        EventType.TOOL_CALL_FINISHED,
    ]
    started, finished = recorded
    assert started[1]["call_id"] == "call-42"
    assert started[1]["status"] == "running"
    assert finished[1]["call_id"] == "call-42"
    assert finished[1]["status"] == "completed"
    assert finished[1]["result"] == {"echo": {"q": "x"}}

    # 落库记录带 started_at，历史投影才能把卡片放回调用处。
    entries = profile.drain_tool_calls()
    assert len(entries) == 1
    assert entries[0]["tool_call_id"] == "call-42"
    assert entries[0]["started_at"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_invoke_without_sink_still_records(actor: User) -> None:
    """没有事件出口（子代理 / 测试）时不崩，工具调用照常落库。"""
    profile = _profile(actor, event_sink=None)
    invoke = _make_tool_function(_spec())

    result = await invoke(_run_context(profile), q="x")

    assert result["echo"] == {"q": "x"}
    entries = profile.drain_tool_calls()
    assert len(entries) == 1
    assert entries[0]["status"] == "completed"


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_invoke_failure_emits_failed_status(actor: User) -> None:
    """工具执行失败：结束事件带 failed 状态与错误，不吞异常。"""
    def boom(args: Mapping[str, object], context) -> Mapping[str, object]:
        """抛出底层失败，模拟工具执行异常。"""
        raise RuntimeError("底层失败")

    recorded, sink = _recording_sink()
    profile = _profile(actor, event_sink=sink)
    spec = ToolSpec(
        name="boom", description="测试",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.READ, handler=boom,
    )
    invoke = _make_tool_function(spec)

    result = await invoke(_run_context(profile), q="x")

    assert "execution_failed" in result
    _, finished = recorded
    assert finished[0] == EventType.TOOL_CALL_FINISHED
    assert finished[1]["status"] == "failed"
    assert finished[1]["error"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_invoke_sink_failure_does_not_break_execution(actor: User) -> None:
    """事件出口本身故障时工具执行不受影响（体验增强不能反噬主链路）。"""
    async def broken_sink(event_type: str, payload: Mapping[str, object]) -> None:
        """模拟事件出口自身故障。"""
        raise RuntimeError("channel layer 不可用")

    profile = _profile(actor, event_sink=broken_sink)
    invoke = _make_tool_function(_spec())

    result = await invoke(_run_context(profile), q="x")

    assert result["echo"] == {"q": "x"}
    assert len(profile.drain_tool_calls()) == 1


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_invoke_uncaught_exception_emits_failed_and_reraises(
    actor: User,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """主体未捕获异常：补发 failed 终态事件后**重抛原异常**。

    started 事件在调用一进来就发出；若门控/审批/执行任何环节崩溃而终态
    事件缺失，前端卡片会永远停在 running。这里验证兜底路径：错误语义
    （异常类型与消息）不变，前端仍能拿到 failed 终态。
    """
    from src.apps.agent import agents as agents_module

    async def broken_execute(*args: object, **kwargs: object) -> None:
        """模拟执行委托崩溃，验证终态事件兜底。"""
        raise RuntimeError("执行委托崩溃")

    monkeypatch.setattr(agents_module, "execute_tool", broken_execute)

    recorded, sink = _recording_sink()
    profile = _profile(actor, event_sink=sink)
    invoke = _make_tool_function(_spec())

    with pytest.raises(RuntimeError, match="执行委托崩溃"):
        await invoke(_run_context(profile), q="x")

    assert [event for event, _ in recorded] == [
        EventType.TOOL_CALL_STARTED,
        EventType.TOOL_CALL_FINISHED,
    ]
    assert recorded[-1][1]["status"] == "failed"
    assert "执行委托崩溃" in str(recorded[-1][1]["error"])


@pytest.mark.django_db(transaction=True)
def test_profile_with_render_inputs_preserves_event_sink(monkeypatch: pytest.MonkeyPatch, actor: User) -> None:
    """重建画像时必须保留事件出口，否则实时事件静默丢失。

    `build_agent` 会按工具数重建画像，事件出口若没带过去，工具调用就只剩
    落库记录，前端收不到实时卡片。
    """
    from src.apps.agent import agents

    recorded, sink = _recording_sink()
    profile = _profile(actor, event_sink=sink)

    rebuilt = agents._profile_with_render_inputs(
        profile, tool_count=3, role_prompt="探索",
    )
    # 工具数变化会重建画像；sink 必须原样带上。
    assert rebuilt.event_sink is sink
