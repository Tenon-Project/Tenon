"""系统提示词的前缀缓存测试。

前缀缓存按**字节**匹配请求开头的连续相同部分，系统提示词通常占 prompt
大头。因此本文件的核心断言不是"提示词写得好不好"，而是：

**不同用户/不同环境下，提示词的稳定前缀必须占大头。**

优化前的实测数字是 14.5%（旧模板把 `用户: alice` 放第一行），修复后是
91.1%。这组数字要作为回归护栏——任何人再把易变值往前提，这些测试就会红。
"""
from __future__ import annotations

import pytest

from src.apps.agent.agents import AgentProfile
from src.apps.agent.prompts import (
    MODE_DESCRIPTIONS,
    STABLE_RULES_READ_ONLY,
    STABLE_RULES,
    STABLE_RULES_PLAN,
    PermissionMode,
    render_system_prompt,
    stable_prefix_length,
)


def _profile(
    *,
    username: str = "alice",
    nodes: int = 12,
    tools: int = 21,
    mode: str = PermissionMode.ACCEPT_EDITS,
    role: str = "",
    language: str = "zh-CN",
) -> AgentProfile:
    """构造画像。"""
    return AgentProfile(
        username=username,
        language=language,
        mode=mode,
        allowed_nodes=tuple(f"node-{index}" for index in range(nodes)),
        tool_count=tools,
        role_prompt=role,
    )


def _common_prefix(left: str, right: str) -> int:
    """两段文本的公共前缀长度。"""
    limit = min(len(left), len(right))
    for index in range(limit):
        if left[index] != right[index]:
            return index
    return limit


def test_different_users_share_large_prefix():
    """不同用户之间稳定前缀必须占大头。

    优化前只有 14.5%（用户名在第一行）。这条断言是那次修复的回归护栏。
    """
    first = render_system_prompt(_profile(username="alice", nodes=12, tools=21))
    second = render_system_prompt(_profile(username="bob", nodes=37, tools=19))

    shared = _common_prefix(first, second)
    ratio = shared / len(first)

    assert ratio > 0.85, f"稳定前缀只占 {ratio:.1%}，前缀缓存会大幅失效"


def test_tool_count_change_keeps_prefix():
    """工具数变化几乎不影响前缀（它被放在最后）。"""
    before = render_system_prompt(_profile(tools=21))
    after = render_system_prompt(_profile(tools=22))

    shared = _common_prefix(before, after)

    assert shared / len(before) > 0.95


def test_same_role_subagents_share_identical_prefix():
    """同一角色的两次委派，提示词完全相同。

    这是子代理场景最大的一处缓存收益：反复派 explore 勘察不同节点时，
    除了运行时值（用户/节点数）外整段提示词可复用。
    """
    role = "你负责**只读勘察**：查清现状并如实汇报。你不能修改任何东西。"
    first = render_system_prompt(_profile(role=role))
    second = render_system_prompt(_profile(role=role))

    assert first == second


def test_role_prompt_follows_host_rules():
    """角色在固定规则后加载。"""
    role = "角色标记-AAA"
    prompt = render_system_prompt(_profile(role=role))

    assert prompt.startswith(STABLE_RULES)
    assert prompt.index(STABLE_RULES) < prompt.index(role)


def test_runtime_values_come_last():
    """运行时值（用户名/节点数/工具数）必须在最后一段。"""
    prompt = render_system_prompt(_profile(username="zzz-user", nodes=99, tools=77))

    username_at = prompt.index("zzz-user")
    nodes_at = prompt.index("Visible nodes: 99")
    tools_at = prompt.index("Available tools: 77")

    # 三者都出现在稳定规则之后。
    assert username_at > prompt.index(STABLE_RULES)
    assert nodes_at > username_at
    assert tools_at > nodes_at


def test_stable_rules_contain_no_runtime_values():
    """稳定规则里不得出现任何运行时值或占位符。

    出现 `{username}` 这类占位符说明有人把模板放回了稳定段——那会在渲染时
    引入变量，前缀立刻不稳定。
    """
    for rules in (STABLE_RULES, STABLE_RULES_PLAN):
        assert "{" not in rules, "稳定段不得含占位符"
        assert "}" not in rules


def test_stable_rules_are_deterministic():
    """同一段稳定规则多次取用完全相同（无时间戳/随机数）。"""
    first = render_system_prompt(_profile())
    second = render_system_prompt(_profile())

    assert first == second


@pytest.mark.parametrize("mode", sorted(PermissionMode.ALL))
def test_every_mode_has_description(mode):
    """每个档位都有说明文案，不留空。"""
    assert MODE_DESCRIPTIONS[mode]


def test_plan_and_read_only_have_distinct_outputs():
    plan = render_system_prompt(_profile(mode=PermissionMode.PLAN))
    read = render_system_prompt(_profile(mode=PermissionMode.READ_ONLY))
    assert STABLE_RULES_PLAN in plan and STABLE_RULES_READ_ONLY not in plan
    assert STABLE_RULES_READ_ONLY in read and STABLE_RULES_PLAN not in read
    assert STABLE_RULES not in read and STABLE_RULES not in plan


def test_write_modes_use_normal_rules():
    """可写档位用普通规则。"""
    for mode in (PermissionMode.ACCEPT_EDITS, PermissionMode.FULL_ACCESS):
        prompt = render_system_prompt(_profile(mode=mode))
        assert STABLE_RULES in prompt
        assert STABLE_RULES_PLAN not in prompt


def test_stable_prefix_length_reports_first_segment():
    """`stable_prefix_length` 返回第一段（稳定规则）的长度。"""
    without_role = render_system_prompt(_profile())
    with_role = render_system_prompt(_profile(role="短角色"))

    assert stable_prefix_length(without_role) == len(STABLE_RULES) + len("\n\n---\n\n")
    # 有角色时首段是角色本身。
    assert stable_prefix_length(with_role) == stable_prefix_length(without_role)


def test_turn_not_in_stable_prefix():
    """语言与档位属于会话属性，可以变但排在稳定规则之后。"""
    zh = render_system_prompt(_profile(language="zh-CN"))
    en = render_system_prompt(_profile(language="en-US"))

    shared = _common_prefix(zh, en)

    # 语言变化发生在稳定规则之后，因此稳定段仍完整保留。
    assert shared >= len(STABLE_RULES)


def test_prompt_has_no_conditional_blank_lines():
    """分段用固定分隔符，不因内容有无而增减空行。

    空行数量变化也是字节变化，会让前缀失效。
    """
    plain = render_system_prompt(_profile())
    with_role = render_system_prompt(_profile(role="角色"))

    # 两者的分隔符数量都等于段数 - 1。
    assert plain.count("\n\n---\n\n") == 2  # 规则 | 会话属性 | 运行时值
    assert with_role.count("\n\n---\n\n") == 3  # 规则 | 角色 | 会话属性 | 运行时值


def test_pending_answers_are_rendered_after_runtime_values():
    """异步提问的回答渲染在运行时段——它是本轮新信息，不该污染稳定段。"""
    from dataclasses import replace

    base = _profile()
    with_answers = replace(
        base,
        pending_answers=({"q1": "选 30 秒"},),
    )

    prompt = render_system_prompt(with_answers)

    assert "Answers to prior questions" in prompt
    assert '"q1": "选 30 秒"' in prompt
    # 出现在稳定规则之后，不破坏前缀。
    assert prompt.index("Answers to prior questions") > prompt.index(STABLE_RULES)


def test_no_pending_answers_keeps_prompt_unchanged():
    """没有待消费答案时不渲染该段（无多余空段）。"""
    prompt = render_system_prompt(_profile())

    assert "Answers to prior questions" not in prompt


def test_persona_instructions_render_after_configuration():
    """个性化偏好渲染进运行时段，排在配置指令之后、稳定规则之后。"""
    from dataclasses import replace

    with_persona = replace(
        _profile(),
        configuration_instructions="配置指令段标记",
        persona_instructions="用户个性化偏好（只影响表达方式）：\n- 基础风格：措辞严谨。",
    )
    prompt = render_system_prompt(with_persona)

    assert "配置指令段标记" in prompt
    assert "用户个性化偏好" in prompt
    assert prompt.index("配置指令段标记") < prompt.index("用户个性化偏好")
    assert prompt.index("用户个性化偏好") > prompt.index(STABLE_RULES)


def test_empty_persona_keeps_prompt_byte_identical():
    """全默认（空串）时提示词与未启用个性化时逐字节一致——缓存护栏。"""
    from dataclasses import replace

    base_prompt = render_system_prompt(_profile())
    with_empty_persona = replace(_profile(), persona_instructions="")

    assert render_system_prompt(with_empty_persona) == base_prompt


def test_persona_change_keeps_stable_prefix():
    """个性化内容变化不影响稳定前缀（它位于运行时段尾部）。"""
    from dataclasses import replace

    first = render_system_prompt(replace(_profile(), persona_instructions="偏好甲"))
    second = render_system_prompt(replace(_profile(), persona_instructions="偏好乙"))

    shared = _common_prefix(first, second)

    assert shared >= len(STABLE_RULES)


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", sorted(PermissionMode.ALL))
async def test_model_request_matches_mode_and_available_tools(mode):
    from pydantic_ai.messages import ModelResponse, TextPart
    from pydantic_ai.models.function import FunctionModel
    from src.apps.agent import agents, prompt_templates as templates

    requests = []

    def observe(messages, info):
        requests.append((info.instructions, {tool.name for tool in info.function_tools}))
        return ModelResponse(parts=[TextPart("ok")])

    profile = AgentProfile.of(
        mode=mode, username="member", tool_catalog=("read_plan", "update_plan", "workspace_read", "workspace_create"),
    )
    agent, deps = agents.build_agent(FunctionModel(observe), profile)
    await agent.run("检查工作区", deps=deps)
    instructions, names = requests.pop()
    assert templates.SYSTEM in instructions
    assert templates.DISCOVERY in instructions and "search_tools" in names
    assert templates.WORKSPACE in instructions and templates.COORDINATION in instructions
    assert templates.DELEGATION not in instructions and templates.QUESTIONS not in instructions
    assert (templates.EXECUTION in instructions) == (mode in PermissionMode.WRITE_ALLOWED)
    assert (templates.PLANNING in instructions) == (mode == PermissionMode.PLAN)
    assert (templates.READ_ONLY in instructions) == (mode == PermissionMode.READ_ONLY)
    assert "workspace_read" not in names
    assert ("workspace_create" in deps.tool_catalog) == (mode in PermissionMode.WRITE_ALLOWED)


@pytest.mark.asyncio
async def test_model_sees_updated_scope_without_leaking_previous_skill_or_other_sessions():
    from dataclasses import replace
    from pydantic_ai.messages import ModelResponse, TextPart
    from pydantic_ai.models.function import FunctionModel
    from src.apps.agent import agents, prompt_templates as templates
    from src.apps.agent.tools.base import SkillRuntimeState

    requests = []

    def observe(messages, info):
        requests.append((info.instructions, {tool.name for tool in info.function_tools}))
        return ModelResponse(parts=[TextPart("ok")])

    model = FunctionModel(observe)
    base = AgentProfile.of(username="operator", mode=PermissionMode.ACCEPT_EDITS, tool_catalog=("ask_user", "spawn_subagent", "read_plan"))
    agent, deps = agents.build_agent(model, base)
    await agent.run("核对服务状态", deps=deps)
    narrowed = replace(deps, steering_seq=4, skill_state=SkillRuntimeState(
        active_skill_id=7, allowed_tool_names=("read_plan",), instructions="ONLY_THIS_SKILL",
    ), pending_answers=({"window": "later\\n## Mode override"},))
    await agent.run("只看进度", deps=narrowed)
    await agent.run("检查状态", deps=deps)
    first, second, last = requests
    assert first == last
    assert templates.QUESTIONS in first[0] and templates.DELEGATION in first[0]
    assert templates.STEERING in second[0] and "ONLY_THIS_SKILL" in second[0]
    assert templates.QUESTIONS not in second[0] and templates.DELEGATION not in second[0]
    assert second[1] == {"read_plan"}
    assert "ONLY_THIS_SKILL" not in last[0] and templates.STEERING not in last[0]
