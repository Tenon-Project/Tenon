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
        captured.update({tool.name: tool for tool in info.function_tools})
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
        assert captured[name].description == spec.description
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

    assert results[0]["denied_by_permission"] == "restrictedPermission"
    execute.assert_not_awaited()
    audit.assert_awaited_once()
