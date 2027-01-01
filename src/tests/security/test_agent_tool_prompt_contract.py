"""Agent 工具提示契约测试：模型可见工具与权限门控。"""

from copy import deepcopy
from unittest.mock import AsyncMock

import pytest
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel

from src.apps.agent import agents
from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.agent.tools.modes import PermissionMode
from src.apps.agent.tools.registry import all_tool_specs


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", sorted(PermissionMode.ALL))
async def test_model_receives_declared_tool_parameters(mode):
    """模型按权限模式收到声明的工具参数 schema，且不发生漂移。"""
    specs = all_tool_specs()
    original = {spec.name: deepcopy(spec.parameters_schema) for spec in specs}
    captured = {}

    def respond(messages, info):
        """捕获模型可见的工具定义并返回固定文本。"""
        current = {tool.name: tool for tool in info.function_tools}
        if not captured:
            assert "search_tools" in current
            assert all(spec.name not in current for spec in specs if spec.category == "workspace")
        captured.update({name: tool for name, tool in current.items() if name != "search_tools"})
        previous = [part.content for part in messages[-1].parts if isinstance(part, ToolReturnPart)]
        page = previous[-1]["next_page"] if previous else 1
        if page:
            return ModelResponse(parts=[ToolCallPart("search_tools", {"page": page}, tool_call_id=f"page-{page}")])
        return ModelResponse(parts=[TextPart("完成")])

    agent, profile = agents.build_agent(FunctionModel(respond), agents.AgentProfile(mode=mode))
    await agent.run("列出可用能力", deps=profile)

    expected = {
        spec.name: spec for spec in specs
        if spec.handler is not None
        and (profile.is_superuser or not spec.superuser_only)
        and (mode in PermissionMode.WRITE_ALLOWED or spec.risk_level is RiskLevel.READ)
    }
    assert captured.keys() == expected.keys()
    for name, spec in expected.items():
        assert captured[name].description == spec.model_description
        assert captured[name].parameters_json_schema == original[name]
        assert spec.parameters_schema == original[name]
    assert captured["ask_user"].parameters_json_schema["required"] == ["questions"]


@pytest.mark.asyncio
async def test_declared_schema_does_not_bypass_permission_gate(monkeypatch):
    """声明 schema 不会绕过权限门：受限工具被拒且留审计。"""
    spec = ToolSpec(
        name="restricted_operation", description="受限操作",
        parameters_schema={"type": "object", "properties": {}, "additionalProperties": False},
        risk_level=RiskLevel.WRITE, required_permission="restrictedPermission",
        handler=lambda args, context: {},
    )
    execute = AsyncMock()
    audit = AsyncMock()
    monkeypatch.setattr(agents, "all_tool_specs", lambda: (spec,))
    monkeypatch.setattr(agents, "execute_tool", execute)
    monkeypatch.setattr(agents, "_record_denial", audit)
    results = []

    def respond(messages, info):
        """按轮次回放工具调用或返回工具结果。"""
        for part in messages[-1].parts:
            if isinstance(part, ToolReturnPart):
                results.append(part.content)
        if results:
            return ModelResponse(parts=[TextPart("无权限")])
        return ModelResponse(parts=[ToolCallPart(spec.name, {}, tool_call_id="restricted-call")])

    agent, profile = agents.build_agent(
        FunctionModel(respond), agents.AgentProfile(mode=PermissionMode.ACCEPT_EDITS),
    )
    await agent.run("执行操作", deps=profile)

    assert isinstance(results[0], str)
    assert "Access requirement: restrictedPermission" in results[0]
    assert "identity_missing" in results[0]
    execute.assert_not_awaited()
    audit.assert_awaited_once()


def test_host_tool_prompts_match_both_catalogs():
    from dataclasses import replace

    from src.apps.agent.prompt_templates import TOOLS
    from src.apps.agent.tools.builtin import _BUILTIN_MODULES
    from src.apps.mcp.services.catalog import _project_spec

    def check_parameters(value):
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "description" and isinstance(child, str):
                    assert not any("\u4e00" <= char <= "\u9fff" for char in child), child
                check_parameters(child)
        elif isinstance(value, list):
            for child in value:
                check_parameters(child)

    specs = {spec.name: spec for _, group in _BUILTIN_MODULES for spec in group}
    assert specs.keys() == TOOLS.keys()
    for name, spec in specs.items():
        assert spec.model_description == TOOLS[name]
        assert TOOLS[name] and not any("\u4e00" <= char <= "\u9fff" for char in TOOLS[name])
        check_parameters(spec.parameters_schema)
        assert _project_spec(spec).description.startswith(TOOLS[name])
    for source in ({"plugin_id": "external"}, {"category": "mcp"}, {"owner_user_id": 1}):
        assert replace(specs["ask_user"], description="外部说明", **source).model_description == "外部说明"
