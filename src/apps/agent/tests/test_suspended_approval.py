"""挂起式审批与续跑恢复的回归。

覆盖上一会话遗留的能力缺口：审批此前**只有内联等待**一种形态——需要
审批时整轮运行被挂起最多 300 秒，后台子代理遇到系统级操作直接失败。

本文件验证：
- 挂起风格下审批创建后立即返回"待审批"，本轮正常运行结束；
- 批准后能带 deferred tool results 续跑，把结果喂回模型；
- 内联风格**不**被续跑重复触发（同一个工具不能被执行两次）；
- 缺少 call_id 时不续跑（无标识则无法与 deferred 调用配对）。
"""
from __future__ import annotations

from unittest.mock import patch

import pytest
from django.core.cache import cache
from django.test import override_settings

from src.apps.agent import repositories as repo
from src.apps.agent.models import (
    AgentApproval,
    ApprovalStatus,
    RunStatus,
    ToolCallStatus,
)
from src.apps.agent.services import approval_resume
from src.apps.agent.tools import approval_flow
from src.apps.user_manager.models import User


@pytest.fixture(autouse=True)
def _locmem_cache():
    """用本地内存缓存，避免测试依赖 Redis。"""
    with override_settings(CACHES={
        "default": {"BACKEND": "django.core.cache.backends.locmem.CacheClass" if False else "django.core.cache.backends.locmem.LocMemCache"},
    }):
        cache.clear()
        yield
        cache.clear()


@pytest.fixture
def owner(db) -> User:
    """会话所有者。"""
    from src.tests.security.fixtures import grant_user_codes

    user = User.objects.create(
        userName="suspended_owner", password="x", passwordSalt="salt-susp",
    )
    grant_user_codes(user, "useAgent", group_key="approval-test-user", group_name="审批续跑测试")
    return user


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_guard_grant_auto_approves_tool_call(owner: User) -> None:
    """预授权（Guard）命中时直接批准 AgentApproval 并允许继续执行。"""
    from asgiref.sync import sync_to_async

    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
    from src.apps.core.guard.models import GuardGrant

    session = await sync_to_async(repo.create_session)(owner, title="预授权")
    run = await sync_to_async(repo.create_run)(session.pk, user_message="重启节点")
    spec = ToolSpec(
        name="reboot_node",
        description="重启节点",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.WRITE,
    )
    context = ToolContext(
        user=owner, user_id=owner.pk, session_id=session.pk, run_id=run.pk,
    )
    await sync_to_async(GuardGrant.objects.create)(
        kind_id="agent.tool.call",
        grantee_user_id=owner.pk,
        lifetime="forever",
        max_risk=4,
        issued_by=owner.pk,
    )

    outcome = await approval_flow.request_approval(
        spec, {"node_uuid": "n-1"}, context, call_id="call-guard-1",
    )

    assert outcome.approved is True
    assert outcome.status == ApprovalStatus.APPROVED

    def _read() -> tuple[AgentApproval, str]:
        """在同步上下文里读回审批状态与工具调用状态。"""
        approval = AgentApproval.objects.select_related("tool_call").get(
            pk=outcome.approval_id,
        )
        return approval, str(approval.tool_call.status)

    approval, tool_status = await sync_to_async(_read)()
    assert approval.status == ApprovalStatus.APPROVED
    assert tool_status == ToolCallStatus.APPROVED


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_suspended_request_returns_pending_without_waiting(owner: User) -> None:
    """挂起风格：立刻返回 pending，且工具调用停在待审批状态。"""
    from asgiref.sync import sync_to_async

    from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec

    session = await sync_to_async(repo.create_session)(owner, title="挂起")
    run = await sync_to_async(repo.create_run)(session.pk, user_message="重启节点")
    spec = ToolSpec(
        name="reboot_node",
        description="重启节点",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.WRITE,
    )
    context = ToolContext(
        user=owner, user_id=owner.pk, session_id=session.pk, run_id=run.pk,
    )

    with patch(
        "src.apps.core.guard.confirm.offline.issue_ticket",
        lambda **_kwargs: "suspended-approval-ticket",
    ):
        outcome = await approval_flow.request_approval(
            spec, {"node_uuid": "n-1"}, context, call_id="call-susp-1",
        )

    # 关键：状态是 pending 而不是 approved/denied —— 调用方据此把
    # "待审批"交给模型，本轮正常收尾。
    assert outcome.approved is False
    assert outcome.status == ApprovalStatus.PENDING

    def _read() -> tuple[AgentApproval, str]:
        """在同步上下文里读回审批状态。"""
        approval = AgentApproval.objects.select_related("tool_call").get(
            pk=outcome.approval_id,
        )
        return approval, str(approval.tool_call.status)

    approval, tool_status = await sync_to_async(_read)()
    assert approval.status == ApprovalStatus.PENDING
    # call_id 落进元数据：续跑要靠它把结果与 deferred 调用配对。
    assert dict(approval.metadata or {}).get("call_id") == "call-susp-1"
    assert tool_status == ToolCallStatus.WAITING_APPROVAL


@pytest.mark.django_db
def test_pending_call_ids_lists_waiting_calls(owner: User) -> None:
    """能列出会话内仍在等待的调用标识（供重连判断与批量恢复）。"""
    session = repo.create_session(owner, title="待审批列表")
    run = repo.create_run(session.pk, user_message="x")
    call = repo.create_tool_call(
        run.pk, tool_name="reboot_node", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
    )
    repo.create_approval(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-a"},
    )
    other_call = repo.create_tool_call(
        run.pk, tool_name="reboot_node", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
    )
    other = repo.create_approval(
        tool_call_id=other_call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-b"},
    )
    repo.decide_approval(
        approver=owner, approval_id=other.pk, status=ApprovalStatus.REJECTED,
    )

    assert approval_resume.pending_call_ids(session.pk) == ["call-a"]


@pytest.mark.django_db
def test_resume_context_requires_call_id(owner: User) -> None:
    """缺少 call_id 时续跑上下文为 None（无法与 deferred 调用配对）。"""
    session = repo.create_session(owner, title="缺标识")
    run = repo.create_run(session.pk, user_message="x")
    call = repo.create_tool_call(
        run.pk, tool_name="reboot_node", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
    )
    approval = repo.create_approval(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={},
    )
    repo.decide_approval(
        approver=owner, approval_id=approval.pk, status=ApprovalStatus.APPROVED,
    )

    assert approval_resume._load_resume_context(approval.pk) is None


@pytest.mark.django_db
def test_resume_context_carries_decision_and_args(owner: User) -> None:
    """有 call_id 时上下文带齐执行所需信息。"""
    session = repo.create_session(owner, title="上下文")
    run = repo.create_run(session.pk, user_message="x")
    call = repo.create_tool_call(
        run.pk, tool_name="reboot_node", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
        args_redacted={"node_uuid": "n-9"},
    )
    approval = repo.create_approval(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-ctx"},
    )
    repo.decide_approval(
        approver=owner, approval_id=approval.pk, status=ApprovalStatus.APPROVED,
    )

    context = approval_resume._load_resume_context(approval.pk)

    assert context is not None
    assert context["call_id"] == "call-ctx"
    assert context["tool_name"] == "reboot_node"
    assert context["args"] == {"node_uuid": "n-9"}
    assert context["approved"] is True
    assert context["session_id"] == session.pk


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_resume_reports_missing_tool(owner: User) -> None:
    """工具已不在注册表时续跑明确失败，而不是静默什么也不做。"""
    from asgiref.sync import sync_to_async

    session = await sync_to_async(repo.create_session)(owner, title="工具缺失")
    run = await sync_to_async(repo.create_run)(session.pk, user_message="x")
    call = await sync_to_async(repo.create_tool_call)(
        run.pk, tool_name="ghost_tool_xyz", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
    )
    approval = await sync_to_async(repo.create_approval)(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-ghost"},
    )
    await sync_to_async(repo.decide_approval)(
        approver=owner, approval_id=approval.pk, status=ApprovalStatus.APPROVED,
    )

    outcome = await approval_resume.resume_after_approval(approval.pk, owner=owner)

    assert outcome.resumed is False
    assert "未注册" in outcome.reason


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_fast_approval_waits_then_resumes(owner: User, monkeypatch) -> None:
    """审批先于挂起轮收尾到达：续跑**等待收敛后执行**，而不是跳过。

    挂起后模型还要写一条收尾消息（一次 LLM 往返）。用户如果在这几秒内
    点了批准，originating run 尚未终态——若续跑逻辑直接跳过，审批被消费、
    工具永远不执行。这里让"终态"延迟到达，断言续跑在收敛后照常发生。
    """
    import asyncio
    from types import SimpleNamespace

    from asgiref.sync import sync_to_async

    from src.apps.agent.services import chat as chat_service

    session = await sync_to_async(repo.create_session)(owner, title="快速批准")
    run = await sync_to_async(repo.create_run)(session.pk, user_message="x")
    call = await sync_to_async(repo.create_tool_call)(
        run.pk, tool_name="reboot_node", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
    )
    approval = await sync_to_async(repo.create_approval)(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-fast"},
    )
    await sync_to_async(repo.decide_approval)(
        approver=owner, approval_id=approval.pk, status=ApprovalStatus.APPROVED,
    )
    # **必须刷新**：decide_approval 的事务里改的是它自己查到的行，测试手里
    # 的旧对象状态还是 pending——直接传下去会让续跑走"非批准早退"分支，
    # 测试因错误原因通过（实测踩过）。
    await sync_to_async(approval.refresh_from_db)()
    assert approval.status == ApprovalStatus.APPROVED

    # 把等待缩短到毫秒级：轮询两拍后把挂起轮翻到终态。
    monkeypatch.setattr(chat_service, "_RESUME_RUN_WAIT_SECONDS", 5.0)
    monkeypatch.setattr(chat_service, "_RESUME_RUN_POLL_SECONDS", 0.05)

    resumed: list[dict] = []

    async def _fake_resume(approval_id, *, consumer, owner):
        """记录触发续跑的审批标识，不真正执行续跑。"""
        resumed.append({"approval_id": approval_id})

    monkeypatch.setattr(
        "src.apps.agent.services.approval_resume.resume_after_approval", _fake_resume,
    )

    async def _finish_later():
        """模拟挂起轮的收尾：稍后把 run 翻到 completed。"""
        await asyncio.sleep(0.15)
        await sync_to_async(repo.complete_run)(run.pk)

    finisher = asyncio.create_task(_finish_later())

    class _Consumer:
        """记录事件的 consumer 桩。"""

        def __init__(self) -> None:
            """初始化事件记录列表。"""
            self.events: list[str] = []

        async def send_envelope(self, event_type, payload=None):
            """记录事件类型。"""
            self.events.append(event_type)

    consumer = _Consumer()
    await chat_service._resume_after_decision(consumer, owner, approval)
    await finisher

    assert resumed, "挂起轮收敛后应执行续跑"
    assert resumed[0]["approval_id"] == approval.pk


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_resume_gives_up_when_turn_never_settles(owner: User, monkeypatch) -> None:
    """挂起轮迟迟不收敛：等待超时后放弃并明确报错，而不是永远挂住决策方。

    这只会在异常场景出现（收尾协程崩溃且回收任务也没跑到）。放弃时必须
    让决策方知道（WS error），而不是静默吞掉——静默等于"批准了却没下文"。
    """
    from asgiref.sync import sync_to_async

    from src.apps.agent.services import chat as chat_service

    session = await sync_to_async(repo.create_session)(owner, title="永不收敛")
    run = await sync_to_async(repo.create_run)(session.pk, user_message="x")
    call = await sync_to_async(repo.create_tool_call)(
        run.pk, tool_name="reboot_node", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
    )
    approval = await sync_to_async(repo.create_approval)(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-stuck"},
    )
    await sync_to_async(repo.decide_approval)(
        approver=owner, approval_id=approval.pk, status=ApprovalStatus.APPROVED,
    )
    await sync_to_async(approval.refresh_from_db)()

    # 等待上限压到 0.3s、轮询 0.05s：测试总耗时可忽略。
    monkeypatch.setattr(chat_service, "_RESUME_RUN_WAIT_SECONDS", 0.3)
    monkeypatch.setattr(chat_service, "_RESUME_RUN_POLL_SECONDS", 0.05)

    class _Consumer:
        """记录事件的 consumer 桩。"""

        def __init__(self) -> None:
            """初始化事件记录列表。"""
            self.events: list[str] = []

        async def send_envelope(self, event_type, payload=None):
            """记录事件类型。"""
            self.events.append(event_type)

    consumer = _Consumer()
    await chat_service._resume_after_decision(consumer, owner, approval)

    # 超时放弃必须让用户知道（error 信封），不能静默。
    assert "error" in consumer.events, consumer.events

@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_rejected_approval_is_not_resumed(owner: User) -> None:
    """拒绝不触发续跑（拒绝本身不需执行任何工具）。"""
    from asgiref.sync import sync_to_async

    from src.apps.agent.services import chat as chat_service

    session = await sync_to_async(repo.create_session)(owner, title="拒绝不续跑")
    run = await sync_to_async(repo.create_run)(session.pk, user_message="x")
    await sync_to_async(repo.cancel_run)(run.pk)
    call = await sync_to_async(repo.create_tool_call)(
        run.pk, tool_name="reboot_node", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
    )
    approval = await sync_to_async(repo.create_approval)(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-rej"},
    )
    await sync_to_async(repo.decide_approval)(
        approver=owner, approval_id=approval.pk, status=ApprovalStatus.REJECTED,
    )

    class _Consumer:
        """记录事件的 consumer 桩。"""

        def __init__(self) -> None:
            """初始化事件记录列表。"""
            self.events: list[str] = []

        async def send_envelope(self, event_type, payload=None):
            """记录事件类型。"""
            self.events.append(event_type)

    consumer = _Consumer()
    await chat_service._resume_after_decision(consumer, owner, approval)

    assert consumer.events == []


def test_continuation_prompt_marks_source_as_system() -> None:
    """续跑提示词必须标注"Host receipt"，避免模型把工具输出归因给用户。

    工具返回值若伪装成用户发言，模型会在后续推理里把观测结果说成
    "用户告诉我…"，事实来源就此错位。
    """
    from src.apps.agent.services.chat import _continuation_prompt

    approved = _continuation_prompt("reboot_node", {"ok": True}, approved=True)
    assert "Host receipt" in approved
    assert "not a user message" in approved
    assert "reboot_node" in approved
    # 要求它继续完成任务，而不是只说"已执行"。
    assert "Continue the original task" in approved

    denied = _continuation_prompt("reboot_node", {"error": "用户拒绝"}, approved=False)
    assert "Host receipt" in denied
    assert "Denied" in denied
    # 拒绝场景要明确禁止重复申请同一操作。
    assert "Do not request the same action again" in denied


def test_continuation_prompt_clips_oversized_payload() -> None:
    """超长工具结果截断并标注，避免把历史撑爆。"""
    from src.apps.agent.services.chat import _continuation_prompt

    huge = {"data": "x" * 20000}
    prompt = _continuation_prompt("probe_tool", huge, approved=True)

    assert "truncated" in prompt
    assert len(prompt) < 9000


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_resume_executes_tool_once_and_writes_reply(owner: User, monkeypatch) -> None:
    """续跑成功路径：工具执行一次、助手消息落库、运行收敛为 completed。

    审查指出的测试盲区：此前**没有任何测试触及续跑成功路径**，因此
    `timezone` / `record_run_failure` 两个 NameError 与"工具已执行但运行
    永久停在 running"全部逃过了全量测试。本测试用桩模型替换真实 LLM，
    但走**真实的** `_resume_suspended_tool` 代码路径。
    """
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import AsyncMock

    from asgiref.sync import sync_to_async
    from django.utils import timezone

    from src.apps.agent.models import AgentMessage, AgentRun
    from src.apps.agent.services import chat as chat_service
    from src.apps.agent.tools.base import RiskLevel, ToolSpec

    session = await sync_to_async(repo.create_session)(owner, title="续跑成功")
    run = await sync_to_async(repo.create_run)(session.pk, user_message="重启节点")
    await sync_to_async(repo.cancel_run)(run.pk)  # 模拟挂起后本轮已结束
    call = await sync_to_async(repo.create_tool_call)(
        run.pk, tool_name="probe_reboot", risk_level="write",
        user_id=owner.pk, session_id=session.pk,
        args_redacted={"node_uuid": "n-1"},
    )
    approval = await sync_to_async(repo.create_approval)(
        tool_call_id=call.pk, approver=owner, run_id=run.pk, session_id=session.pk,
        metadata={"call_id": "call-resume-1"},
    )
    await sync_to_async(repo.decide_approval)(
        approver=owner, approval_id=approval.pk, status=ApprovalStatus.APPROVED,
    )

    spec = ToolSpec(
        name="probe_reboot",
        description="重启节点（探针）",
        parameters_schema={"type": "object", "properties": {}},
        risk_level=RiskLevel.WRITE,
        handler=lambda _args, _ctx: {"ok": True, "executed": 1},
    )
    executions: list[int] = []

    async def fake_execute(_spec, _args, _ctx, **_kwargs):
        """记录执行次数并返回成功结果。"""
        executions.append(1)
        return SimpleNamespace(outcome=SimpleNamespace(value="success"), payload={"ok": True})

    # 注意：`execute_tool` 在 `_resume_suspended_tool` 内部是**函数级导入**
    # （`from apps.agent.tools.gate import execute_tool`），因此必须打在源模块
    # 上——打在 `chat_service` 上不会生效，测试会假绿/假红。
    monkeypatch.setattr("src.apps.agent.tools.gate.execute_tool", fake_execute)

    class _Stream:
        """桩流式结果：产出固定文本。"""

        async def stream_text(self, delta=True):
            """产出增量。"""
            yield "重启完成，节点 n-1 已恢复。"

        async def get_output(self):
            """最终文本。"""
            return "重启完成，节点 n-1 已恢复。"

    class _Ctx:
        """异步上下文管理器包装。"""

        async def __aenter__(self_inner):
            """进入上下文。"""
            return _Stream()

        async def __aexit__(self_inner, *_exc):
            """退出上下文。"""
            return False

    class _StubAgent:
        """替身 Agent：`run_stream` 直接返回可用的异步上下文管理器。"""

        def __init__(self) -> None:
            """初始化提示词记录列表。"""
            self.prompts: list[str] = []

        def run_stream(self_inner, prompt, **_kwargs):
            """记录提示词并返回流式上下文。"""
            self_inner.prompts.append(str(prompt))
            return _Ctx()

    monkeypatch.setattr(
        "src.apps.agent.agents.build_agent",
        lambda model, profile, **kwargs: (_StubAgent(), profile),
    )
    monkeypatch.setattr(
        chat_service, "_load_history_for_resume", lambda *a, **k: [],
    )
    # 测试库没有供应商配置：把模型解析替换成固定结果，避免依赖真实网关。
    monkeypatch.setattr(
        chat_service, "resolve_model",
        lambda *_a, **_k: SimpleNamespace(
            model=object(), context_window=100000, display_name="stub-model",
        ),
    )

    def _bound_session(*_args, **_kwargs):
        """返回带供应商信息的会话桩（本测试不校验供应商绑定）。

        必须是同步函数：调用点用 `sync_to_async` 包它。`user_id` / `skill_key`
        是 `_build_profile` → `restore_session_skill` 的必读字段，缺失会让
        续跑以「对象没有 user_id」失败。
        """
        return SimpleNamespace(
            pk=session.pk, provider_key="stub", model_name="stub",
            title="续跑成功", metadata={}, mode="build",
            user_id=owner.pk, skill_key="",
        )

    monkeypatch.setattr(chat_service.repo, "get_session", _bound_session)
    # 工具注册表里没有探针工具，因此跳过 spec 解析（本测试只验续跑行为）。
    monkeypatch.setattr(
        "src.apps.agent.services.approval_resume._tool_spec", lambda _name: spec,
    )

    class _Consumer:
        """记录事件的 consumer 桩。"""

        def __init__(self) -> None:
            """初始化事件记录列表。"""
            self.events: list[str] = []

        async def send_envelope(self, event_type, payload=None):
            """记录事件类型。"""
            self.events.append(event_type)

    broadcasts: list[tuple[str, dict]] = []

    async def _fake_broadcast(session_id, event_type, payload=None):
        """记录组播事件（终态走 channel layer 广播）。"""
        broadcasts.append((str(event_type), dict(payload or {})))

    monkeypatch.setattr(chat_service, "_broadcast_session_event", _fake_broadcast)

    consumer = _Consumer()
    outcome = await approval_resume.resume_after_approval(
        approval.pk, consumer=consumer, owner=owner,
    )

    assert outcome.resumed is True, outcome.reason
    # 工具**只执行一次**：重复执行会让重启/删除类副作用重复发生。
    assert executions == [1]

    def _verify() -> tuple[str, str, int, bool]:
        """检查运行与消息的落库结果。"""
        new_run = AgentRun.objects.get(pk=outcome.run_id)
        replies = AgentMessage.objects.filter(
            session_id=session.pk, role="assistant", run_id=outcome.run_id,
        )
        content = replies.first().content_redacted if replies.exists() else ""
        waiting = AgentApproval.objects.filter(
            pk=approval.pk, status=ApprovalStatus.PENDING,
        ).exists()
        return new_run.status, content, AgentMessage.objects.filter(run_id=outcome.run_id).count(), waiting

    status, content, message_count, still_pending = await sync_to_async(_verify)()
    # 运行必须收敛（此前缺陷：永久停在 running）。
    assert status == RunStatus.COMPLETED
    assert "重启完成" in content
    assert message_count >= 1
    # 不产生幻影审批。
    assert still_pending is False
    # 续跑的文本要推给前端（增量直发本连接，终态组播给同会话所有连接），
    # 否则用户看到"卡片变已批准"却没有任何下文。
    assert "assistant.delta" in consumer.events
    broadcast_types = [event[0] for event in broadcasts]
    assert "run.completed" in broadcast_types, broadcast_types
    terminal = next(payload for kind, payload in broadcasts if kind == "run.completed")
    # 终态必须带正文快照：前端据此收尾流式消息（isStreaming=false）。
    assert "重启完成" in str(terminal.get("snapshot") or "")
    assert terminal.get("resumed_from_call") == "call-resume-1"
