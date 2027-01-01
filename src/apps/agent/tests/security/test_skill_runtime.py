"""技能的真实模型工具调用、选择恢复与权限收窄。"""
from __future__ import annotations

import asyncio
from types import SimpleNamespace

import pytest
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel

from src.apps.agent import repositories as repo
from src.apps.agent.agents import AgentProfile, _make_tool_function, _permission_denial, build_agent
from src.apps.agent.models import AgentSkill
from src.apps.agent.services import extensions, skills
from src.apps.agent.services.chat import _build_profile
from src.apps.agent.tests.security.test_personal_extensions import actors, body
from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
from src.apps.agent.tools.registry import find_tool, register_tool_specs, unregister_tool_specs

pytestmark = pytest.mark.django_db(transaction=True)


def test_real_model_calls_load_unload_and_prepare_refresh(actors) -> None:
    """同一轮模型请求按技能动态准备工具，取消后可重新使用原工具。"""
    user = actors["owner"]
    session = repo.create_session(user)
    run = repo.create_run(session.pk)
    record = extensions.create_extension(user, "skill", {**body("skill"), "allowed_tools": ["read_plan"], "prompt_template": "SKILL_RUNTIME_SENTINEL：只核对计划。"})
    executions: list[bool] = []
    stages: list[set[str]] = []

    def probe(arguments, context):
        """只有技能取消后此工具才允许执行。"""
        executions.append(True)
        return {"checked": True}

    spec = ToolSpec(name="skill_runtime_probe", description="技能运行探针", parameters_schema={"type": "object", "properties": {}, "additionalProperties": False}, risk_level=RiskLevel.READ, required_permission="agent.use", handler=probe)
    register_tool_specs("host.skill-runtime-test", (spec,))
    try:
        profile = _build_profile(user, session.pk, run.pk)

        def model(messages, info):
            """通过实际 ToolDefinition 准备结果驱动确定性的模型流程。"""
            names = {tool.name for tool in info.function_tools}
            stages.append(names)
            step = len(stages)
            if step == 1:
                assert {"load_skill", "unload_skill", "skill_runtime_probe"} <= names
                return ModelResponse(parts=[ToolCallPart("load_skill", {"skill_id": record.pk}, tool_call_id="load")])
            if step == 2:
                assert "SKILL_RUNTIME_SENTINEL" in info.instructions
                assert "read_plan" in names and "skill_runtime_probe" not in names
                assert "SKILL_RUNTIME_SENTINEL" in str(messages)
                return ModelResponse(parts=[ToolCallPart("unload_skill", {}, tool_call_id="unload")])
            if step == 3:
                assert "SKILL_RUNTIME_SENTINEL" not in info.instructions
                assert "skill_runtime_probe" in names
                return ModelResponse(parts=[ToolCallPart("skill_runtime_probe", {}, tool_call_id="probe")])
            return ModelResponse(parts=[TextPart("技能流程已核对。")])

        agent, bound = build_agent(FunctionModel(model), profile)
        result = asyncio.run(agent.run("核对技能加载与取消。", deps=bound))
        assert result.output == "技能流程已核对。"
        assert len(stages) == 4 and executions == [True]
        assert profile.skill_state is bound.skill_state
        assert profile.skill_state.active_skill_id is None
        session.refresh_from_db()
        assert session.skill_key == ""
        entries = bound.drain_tool_calls()
        assert [entry["tool_name"] for entry in entries] == ["load_skill", "unload_skill", "skill_runtime_probe"]
    finally:
        unregister_tool_specs("host.skill-runtime-test")


def test_skill_binding_restores_and_never_resolves_foreign_id(actors) -> None:
    """刷新恢复真实正文，停用或其他用户技能不能继续绑定。"""
    user = actors["owner"]
    session = repo.create_session(user)
    own = extensions.create_extension(user, "skill", {**body("skill"), "allowed_tools": ["read_plan"]})
    context = ToolContext(user=user, user_id=user.pk, session_id=session.pk, confirm_mode="plan")
    loaded = skills.load_skill(context, str(own.pk))
    assert loaded["instructions"] == own.prompt_template
    session.refresh_from_db()
    restored = skills.restore_session_skill(user, session, "plan")
    assert restored.active_skill_id == own.pk and restored.allowed_tool_names == ("read_plan",)
    profile = AgentProfile.of(username=user.userName, user=user, user_id=user.pk, skill_state=restored)
    assert _permission_denial(find_tool("list_skills").spec, profile) is None
    assert _permission_denial(find_tool("context_status").spec, profile)["denied_by_permission"] == "skill"
    foreign = extensions.create_extension(actors["other"], "skill", body("skill"))
    session.skill_key = "skill:" + str(foreign.pk)
    assert skills.restore_session_skill(user, session, "plan").active_skill_id is None
    session.skill_key = "skill:" + str(own.pk)
    AgentSkill.objects.filter(pk=own.pk).update(enabled=False)
    assert skills.restore_session_skill(user, session, "plan").active_skill_id is None


def test_create_skill_tool_persists_only_personal_and_retries_same_request(actors) -> None:
    """真实工具调用创建可加载的个人技能，无全局写入参数入口。"""
    user = actors["owner"]
    session = repo.create_session(user)
    run = repo.create_run(session.pk)
    profile = AgentProfile.of(username=user.userName, user=user, user_id=user.pk, session_id=session.pk, run_id=run.pk, mode="full_access")
    invoke = _make_tool_function(find_tool("create_skill").spec)
    arguments = {"name": "reusable-check", "instructions": "按证据检查计划。", "allowed_tools": ["read_plan"], "idempotency_key": "same-create-skill"}

    async def call():
        """同一个真实模型工具包装器重复调用。"""
        context = SimpleNamespace(deps=profile, tool_call_id="create")
        first = await invoke(context, **arguments)
        replay = await invoke(context, **arguments)
        invalid = await invoke(context, **arguments, scope="global")
        return first, replay, invalid

    first, replay, invalid = asyncio.run(call())
    assert first["id"] == replay["id"]
    assert "scope is not accepted" in invalid
    record = AgentSkill.objects.get()
    assert record.owner_id == user.pk and record.scope == "user"
    assert record.prompt_template == "按证据检查计划。"


def test_render_profile_preserves_persona_and_skill_state(actors) -> None:
    """构建工具画像不丢失用户风格或技能运行状态。"""
    from src.apps.agent.agents import _profile_with_render_inputs

    profile = AgentProfile.of(username="profile-test", persona_instructions="PERSONA_SENTINEL", skill_catalog="SKILL_CATALOG_SENTINEL")
    rebuilt = _profile_with_render_inputs(profile, tool_count=70, role_prompt="ROLE_SENTINEL")
    assert rebuilt.persona_instructions == "PERSONA_SENTINEL"
    assert rebuilt.skill_catalog == "SKILL_CATALOG_SENTINEL"
    assert rebuilt.skill_state is profile.skill_state


def test_procedure_sources_require_success_in_the_current_run(actors):
    from src.apps.agent.models import AgentToolCall
    from src.apps.agent.tools.skills import _create

    user = actors["owner"]
    session = repo.create_session(user)
    run = repo.create_run(session.pk)
    context = ToolContext(user=user, user_id=user.pk, session_id=session.pk, run_id=run.pk)
    args = {"name": "workflow-review", "idempotency_key": "verified-procedure",
            "instructions": "Review the plan and verify its current version.",
            "evidence_tools": ["read_plan", "read_plan"], "allowed_tools": ["read_plan"]}

    def record(target, status, result):
        return AgentToolCall.objects.create(user=user, session=session, run=target,
            tool_name="read_plan", status=status, result_redacted=result)

    first = record(run, "completed", {"version": 2})
    record(run, "failed", {})
    record(run, "completed", {"status": "queued"})
    record(repo.create_run(session.pk), "completed", {"version": 3})
    with pytest.raises(ValueError):
        _create(args, context)
    assert not AgentSkill.objects.filter(skill_key=args["name"]).exists()
    last = record(run, "completed", {"version": 4})
    result = _create(args, context)
    assert _create(args, context)["id"] == result["id"]
    saved = AgentSkill.objects.get(pk=result["id"])
    assert saved.metadata == {"procedure_source": {"run_id": run.pk, "tool_call_ids": [first.pk, last.pk]}}
    with pytest.raises(ValueError):
        _create({**args, "instructions": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"}, context)
