"""子代理契约与执行器测试。

验证的四条安全契约来自对成熟 Agent 实现的调研：

1. **权限只能收紧**：角色上限与父档位取最小值；子代理没有二次验证状态，
   系统级操作必拒
2. **不能递归**：子代理工具不在子代理的工具集里
3. **不能向用户提问**：ask_user 不在子代理的工具集里（父等子、子等用户
   = 死锁）
4. 拒绝空白任务，允许简短指令

执行器测试用 mock 模型验证真实流程（建子会话、跑任务、写回结果、收割），
不 mock 数据层——状态机与落库正是要验证的部分。
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentSubagent, SubagentStatus
from src.apps.agent.services import subagent_runner
from src.apps.agent.subagents import (
    BUILTIN_ROLES,
    SUBAGENT_FORBIDDEN_TOOLS,
    SubagentSpec,
    allowed_tools_for,
    role_for,
    subagent_status_transition,
)
from src.apps.agent.tools.base import SkillRuntimeState, ToolContext
from src.apps.agent.tools.subagent import SUBAGENT_TOOLS
from src.apps.user_manager.models import User


@pytest.mark.parametrize("background", [False, True])
def test_spawn_tool_forwards_budget(monkeypatch, background):
    """工具 spawn 把预算原样透传给运行器（前台与后台两条路径）。"""
    from src.apps.agent.tools.subagent import _tool_spawn

    captured = {}

    async def spawn(*args, **kwargs):
        """记录关键字参数并返回假的完成结果。"""
        captured.update(kwargs)
        return SimpleNamespace(subagent_id=1, status="completed", result="完成")

    monkeypatch.setattr(subagent_runner, "spawn_background", spawn)
    monkeypatch.setattr(subagent_runner, "spawn_and_wait", spawn)
    _tool_spawn(
        {"task": "分析已提供的材料，返回完整结论和待确认问题", "budget_tokens": 1200,
         "run_in_background": background},
        ToolContext(user=None, user_id=1, session_id=1, model=object()),
    )
    assert captured["budget_tokens"] == 1200


class _FakeResult:
    """模拟 pydantic_ai 的运行结果。"""

    def __init__(self, output: str):
        """持有固定输出文本。"""
        self.output = output


class _FakeAgent:
    """模拟 Agent.run：记录收到的任务，返回固定输出。"""

    def __init__(self, output: str, calls: list):
        """持有固定输出与调用记录列表。"""
        self._output = output
        self._calls = calls

    async def run(self, task, deps=None, usage_limits=None):
        """记录调用并返回固定输出。"""
        self._calls.append(task)
        return _FakeResult(f"子代理结论: {task[:20]}")


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
@pytest.mark.parametrize("budget,status", [(0, SubagentStatus.COMPLETED), (10, SubagentStatus.FAILED)])
async def test_subagent_enforces_model_token_budget(owner, parent_session, budget, status):
    """预算原样落库；额度不足时标记失败，错误信息包含 token 说明。"""
    from pydantic_ai.messages import ModelResponse, TextPart
    from pydantic_ai.models.function import FunctionModel
    from pydantic_ai.usage import RequestUsage
    from src.apps.agent.agents import AgentProfile

    def respond(messages, info):
        """返回带用量统计的固定模型响应。"""
        return ModelResponse(
            parts=[TextPart("已完成分析")], usage=RequestUsage(input_tokens=20, output_tokens=5),
        )

    outcome = await subagent_runner.spawn_and_wait(
        owner, int(parent_session.pk), None, role_key="explore",
        task="分析已经提供的资料，返回结论以及仍需要确认的事项",
        parent_profile=AgentProfile.of(username=owner.userName, user=owner, user_id=owner.pk),
        model=FunctionModel(respond), budget_tokens=budget,
    )

    record = await sync_to_async(AgentSubagent.objects.get)(pk=outcome.subagent_id)
    assert record.budget_tokens == budget
    assert outcome.status == status
    if budget:
        assert "token" in record.error_message.lower()


@pytest.fixture
def owner(db):
    """父会话用户。"""
    user=User.objects.create(
        userName="subagent_parent", password="x", passwordSalt="salt-subagent",
    )
    from src.apps.core.authz.cache import invalidate_user_permissions
    from src.tests.security.fixtures import grant_user_codes

    grant_user_codes(user, "useAgent", group_key="subagent_member", group_name="子智能体成员")
    invalidate_user_permissions(user.pk)
    return user


@pytest.fixture
def parent_session(owner):
    """父会话。"""
    return repo.create_session(owner, title="父会话")


def test_unknown_role_is_rejected():
    """未知角色不能悄悄换成另一个角色执行。"""
    with pytest.raises(ValueError,match="未知"):
        role_for("no-such-role")


def test_task_accepts_short_instructions_and_rejects_whitespace():
    assert SubagentSpec(role_key="general", task="列出在线节点").task == "列出在线节点"
    with pytest.raises(ValueError, match="不能为空"):
        SubagentSpec(role_key="general", task="  ")


def test_task_metadata_must_be_serializable():
    """元数据 metadata 不可序列化时在参数校验阶段报错，而不是落库时炸。"""
    with pytest.raises(ValueError, match="不可序列化"):
        SubagentSpec(
            role_key="general",
            task="查询节点状态",
            metadata={"x": object()},
        )


def test_explore_role_is_read_only():
    """调研角色只允许只读工具。"""
    role = BUILTIN_ROLES["explore"]

    assert role.max_risk_level == "read"
    tools = allowed_tools_for(role, parent_mode="accept_edits")
    assert tools, "调研角色应有可用工具"


def test_tools_never_exceed_parent_mode():
    """子代理工具集不超过父档位：只读父代理派出的子代理也只读。

    这是「角色只能收紧权限」的核心断言。
    """
    role = BUILTIN_ROLES["executor"]  # 角色本身允许 write

    allowed = allowed_tools_for(role, parent_mode="plan")

    # plan 档位不给写工具，executor 角色也拿不到。
    from src.apps.agent.tools.registry import find_tool
    for name in allowed:
        entry = find_tool(name)
        assert entry is not None
        assert entry.spec.risk_level.value in ("read",)


def test_subagent_never_gets_ask_or_spawn_tools():
    """子代理的工具集里没有 ask_user 与 spawn_subagent。

    ask_user 会让父子互等（父等子返回、子等用户回答）；spawn 是递归委派。
    """
    role = BUILTIN_ROLES["general"]
    allowed = set(allowed_tools_for(role, parent_mode="full_access"))

    assert "ask_user" not in allowed
    assert "spawn_subagent" not in allowed
    assert "wait_subagent" not in allowed
    # 声明的禁用表与实际过滤一致。
    assert SUBAGENT_FORBIDDEN_TOOLS.issuperset({"ask_user", "spawn_subagent"})


def test_terminal_status_cannot_go_back():
    """终态不能回到运行态。"""
    with pytest.raises(ValueError, match="终态"):
        subagent_status_transition("completed", "running", depth=1, max_depth=1)


def test_depth_beyond_limit_is_rejected():
    """超过递归深度直接拒绝。"""
    with pytest.raises(PermissionError, match="深度超过上限"):
        subagent_status_transition("pending", "running", depth=2, max_depth=1)


@pytest.fixture
def fake_model(monkeypatch):
    """把 build_agent 换成返回 FakeAgent 的工厂，并记录调用。"""
    calls: list = []

    def _install(output: str = "结论"):
        """安装假的 build_agent 工厂，返回原引用以便恢复。"""
        from src.apps.agent.services import subagent_runner as runner

        original = runner.build_agent_ref

        def fake_build(model, profile, *, role_prompt="", allowed_tool_names=None):
            """记录参数并返回 (FakeAgent, profile)。"""
            calls.append({
                "role_prompt": role_prompt,
                "allowed": tuple(allowed_tool_names or ()),
                "mode": profile.mode,
                "has_two_factor": profile.has_two_factor,
            })
            return _FakeAgent(output, calls), profile

        runner.build_agent_ref = fake_build
        return original

    return _install, calls


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_spawn_and_wait_completes(owner, parent_session, fake_model):
    """阻塞委派：建子会话、跑任务、结果落库、收割拿到摘要。"""
    install, calls = fake_model
    install()

    class _Profile:
        """父代理档案桩：提供 spawn 所需的身份、模式与工具目录字段。"""

        language = "zh-CN"
        persona_instructions = ""
        username = owner.userName
        is_superuser = False
        mode = "accept_edits"
        tool_catalog = ()
        configuration_instructions = ""
        allowed_nodes = ()
        user = owner
        user_id = int(user.pk)
        skill_state = SkillRuntimeState()
        model = object()

    outcome = await subagent_runner.spawn_and_wait(
        owner, int(parent_session.pk), None,
        role_key="explore",
        task="调查 node-a 上的 nginx 配置并汇报监听端口与上游地址",
        parent_profile=_Profile(),
        model=object(),
    )

    assert outcome.status == SubagentStatus.COMPLETED
    assert "子代理结论" in outcome.result
    assert calls, "子代理应该真的跑过"
    assert "Investigate in read-only mode" in calls[0]["role_prompt"]
    # 子代理没有二次验证状态：系统级操作必拒。
    assert calls[0]["has_two_factor"] is False
    record = await sync_to_async(AgentSubagent.objects.get)(pk=outcome.subagent_id)
    assert record.child_session_id is not None
    messages = await sync_to_async(
        lambda: list(repo.list_messages(owner, record.child_session_id, limit=10))
    )()
    assert [item.role for item in messages] == ["user", "assistant"]


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_background_spawn_then_wait(owner, parent_session, fake_model):
    """后台委派：立即返回 running，收割拿到完成结果。"""
    install, _calls = fake_model
    install()

    class _Profile:
        """父代理档案桩：提供 spawn 所需的身份、模式与工具目录字段。"""

        language = "zh-CN"
        persona_instructions = ""
        username = owner.userName
        is_superuser = False
        mode = "accept_edits"
        tool_catalog = ()
        configuration_instructions = ""
        allowed_nodes = ()
        user = owner
        user_id = int(user.pk)
        skill_state = SkillRuntimeState()
        model = object()

    outcome = await subagent_runner.spawn_background(
        owner, int(parent_session.pk), None,
        role_key="general",
        task="整理节点清单并输出 markdown 表格，包含名称与在线状态",
        parent_profile=_Profile(),
        model=object(),
    )
    assert outcome.status == SubagentStatus.RUNNING

    final = await subagent_runner.wait_subagent(outcome.subagent_id, timeout_seconds=30)

    assert final.status == SubagentStatus.COMPLETED
    assert final.result


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_wait_unknown_subagent_reports_unknown(owner, parent_session):
    """未知子代理按 unknown 返回，不抛异常。"""
    outcome = await subagent_runner.wait_subagent(999999)

    assert outcome.status == "unknown"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_spawn_rejects_empty_task(owner, parent_session):
    """空任务在 spawn 阶段就被拒，不建记录。"""
    with pytest.raises(ValueError):
        await subagent_runner.spawn_and_wait(
            owner, int(parent_session.pk), None,
            role_key="general", task="",
            parent_profile=None, model=object(),
        )

    assert not await sync_to_async(AgentSubagent.objects.exists)()


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_failed_subagent_records_error(owner, parent_session, monkeypatch):
    """子代理失败要落到记录里，父代理收割时能看到错误而不是崩掉。"""
    from src.apps.agent.services import subagent_runner as runner

    def boom(model, profile, *, role_prompt="", allowed_tool_names=None):
        """构建即失败。"""
        raise RuntimeError("模型不可用")

    monkeypatch.setattr(runner, "build_agent_ref", boom)

    class _Profile:
        """父代理档案桩：提供 spawn 所需的身份、模式与工具目录字段。"""

        language = "zh-CN"
        persona_instructions = ""
        username = owner.userName
        is_superuser = False
        mode = "accept_edits"
        tool_catalog = ()
        configuration_instructions = ""
        allowed_nodes = ()
        user = owner
        user_id = int(user.pk)
        skill_state = SkillRuntimeState()
        model = object()

    outcome = await subagent_runner.spawn_and_wait(
        owner, int(parent_session.pk), None,
        role_key="general",
        task="执行一个注定失败的任务用于验证错误落库路径是否可靠",
        parent_profile=_Profile(),
        model=object(),
    )

    assert outcome.status == SubagentStatus.FAILED
    record = await sync_to_async(AgentSubagent.objects.get)(pk=outcome.subagent_id)
    assert "模型不可用" in record.error_message


def test_subagent_tools_are_read_level():
    """委派本身是只读级（真正干活的是子代理，工具只负责派发与收割）。"""
    for spec in SUBAGENT_TOOLS:
        assert spec.risk_level.value == "read"
        assert spec.plan_mode_allowed is True


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_spawn_tool_requires_model(owner, parent_session):
    """上下文没有模型对象时明确报错，不静默失败。"""
    spec = next(item for item in SUBAGENT_TOOLS if item.name == "spawn_subagent")

    result = await _run_tool(spec, {
        "task": "查看当前状态",
    }, parent_session, owner, model_obj=None)

    assert "模型对象" in str(result["payload"].get("error", "")) or result["outcome"].value == "failed"


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_spawn_tool_rejects_empty_task(owner, parent_session):
    """工具层同样拒绝空任务。"""
    spec = next(item for item in SUBAGENT_TOOLS if item.name == "spawn_subagent")

    result = await _run_tool(spec, {"task": ""}, parent_session, owner, model_obj=object())

    assert result["outcome"].value == "failed"
    assert "minLength" in str(result["payload"]["error"])


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_background_tool_survives_handler_return(owner, parent_session, fake_model):
    import asyncio

    install, _ = fake_model
    install()
    tools = {tool.name: tool for tool in SUBAGENT_TOOLS}
    started = await _run_tool(tools["spawn_subagent"], {
        "task": "读取训练任务执行进度并核对当前资源状态", "run_in_background": True,
    }, parent_session, owner, model_obj=object())
    identifier = started["payload"]["subagent_id"]
    result = await asyncio.wait_for(_run_tool(tools["wait_subagent"], {
        "subagent_id": identifier,
    }, parent_session, owner, model_obj=object()), timeout=10)
    assert result["payload"]["status"] == "completed"


async def _run_tool(spec, args, parent_session, owner, *, model_obj):
    """在 ToolContext 上执行一个工具。

    Returns
    -------
    tuple
        ``(outcome, payload)``。
    """
    from src.apps.agent.tools.gate import execute_tool

    class _Profile:
        """父代理档案桩：提供 spawn 所需的身份、模式与工具目录字段。"""

        language = "zh-CN"
        persona_instructions = ""
        username = owner.userName
        is_superuser = False
        mode = "accept_edits"
        tool_catalog = ()
        configuration_instructions = ""
        allowed_nodes = ()
        user = owner
        user_id = int(owner.pk)
        skill_state = SkillRuntimeState()
        model = model_obj

    context = ToolContext(
        user=owner,
        user_id=int(owner.pk),
        session_id=int(parent_session.pk),
        model=model_obj,
        parent_profile=_Profile(),
    )
    result = await execute_tool(spec, args, context)
    return {"outcome": result.outcome, "payload": dict(result.payload)}
