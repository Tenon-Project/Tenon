from src.tests.plugin_modules import plugin_paths_for
from dataclasses import asdict
from pathlib import Path
import sys

import pytest
from pydantic_ai.messages import ModelResponse, TextPart
from pydantic_ai.models.function import FunctionModel

PLUGIN_ROOT = plugin_paths_for(__file__).root
if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from backend.definitions import build_repair_operation_module
from src.apps.agent import agents
from src.apps.agent.tools.modes import PermissionMode
from src.apps.agent.tools.plugin_tools import _spec_from_operation


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", sorted(PermissionMode.ALL))
async def test_repair_tool_model_contract(monkeypatch, mode):
    module = build_repair_operation_module()
    declaration = module.operations[0]
    spec = _spec_from_operation(module.module_id, module.hook_name, asdict(declaration))
    monkeypatch.setattr(agents, "all_tool_specs", lambda: (spec,))
    captured = {}

    def respond(messages, info):
        captured.update({tool.name: tool for tool in info.function_tools})
        return ModelResponse(parts=[TextPart("已读取工具定义")])

    agent, profile = agents.build_agent(FunctionModel(respond), agents.AgentProfile(mode=mode))
    await agent.run("查看安装修复能力", deps=profile)

    assert spec.requires_approval is True
    assert spec.plugin_system_service == "node_install"
    assert spec.plugin_system_operation == "repair_command.execute"
    if mode in PermissionMode.WRITE_ALLOWED:
        tool = captured[declaration.operation_id]
        assert tool.description == declaration.description
        assert tool.parameters_json_schema == declaration.parameters_schema
        assert tool.parameters_json_schema["required"] == ["task_id", "command", "idempotency_key"]
    else:
        assert captured == {}
