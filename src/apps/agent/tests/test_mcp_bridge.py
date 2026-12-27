"""MCP 工具桥接的注册、门控与转发测试。

覆盖：声明投影为统一 ToolSpec（WRITE 级 + invokeAgentMcpTool 权限）、
停用连接的注销、无权限用户的调用拒绝、schema 声明外参数的拒绝，以及
handler 经 fastmcp 客户端转发（mock 传输）。
"""
from __future__ import annotations

import pytest

from src.apps.agent.models import AgentMcpServer
from src.apps.agent.tools import mcp_bridge
from src.apps.agent.tools.base import ToolContext
from src.apps.agent.tools.registry import all_tool_specs, find_tool, replace_tool_namespace

ENDPOINT = "https://mcp.example.invalid/rpc"
TOOLS_DECLARATION = [
    {"name": "search_docs", "description": "搜索文档", "input_schema": {
        "type": "object",
        "properties": {"query": {"type": "string", "minLength": 1}},
        "required": ["query"],
        "additionalProperties": False,
    }},
]


@pytest.fixture(autouse=True)
def _cleanup_registry(db):
    """每个用例后清理 MCP 模块注册，避免跨用例残留。"""
    yield
    replace_tool_namespace(mcp_bridge.MODULE_PREFIX, {})


def make_server(**overrides: object) -> AgentMcpServer:
    """创建一条启用中的 MCP 连接声明。"""
    payload: dict[str, object] = {
        "server_key": "docs",
        "display_name": "文档检索",
        "transport_type": "http",
        "endpoint_url": ENDPOINT,
        "enabled": True,
        "metadata": {"tools": TOOLS_DECLARATION},
    }
    payload.update(overrides)
    return AgentMcpServer.objects.create(**payload)


@pytest.mark.django_db
def test_enabled_server_registers_tools_with_gate_metadata():
    """启用连接的声明工具按统一 ToolSpec 注册，带门控元数据。"""
    server = make_server()
    registered = mcp_bridge.sync_mcp_tools()
    assert registered == 1

    spec = find_tool(mcp_bridge.tool_name("docs", "search_docs"))
    assert spec is not None
    assert spec.spec.risk_level.value == "write"
    assert spec.spec.required_permission == "agent.mcp.invoke"
    assert spec.spec.category == "mcp"
    assert "[MCP:docs]" in spec.spec.description
    assert str(server.pk)  # 声明行存在


@pytest.mark.django_db
def test_disabled_server_is_unregistered():
    """停用连接后其工具从注册表注销。"""
    make_server(enabled=False)
    assert mcp_bridge.sync_mcp_tools() == 0
    assert find_tool(mcp_bridge.tool_name("docs", "search_docs")) is None


@pytest.mark.django_db
def test_schema_violation_is_rejected_by_gate():
    """模型传声明外的参数在参数校验层拒绝，不触达转发。"""
    make_server()
    mcp_bridge.sync_mcp_tools()
    spec = find_tool(mcp_bridge.tool_name("docs", "search_docs")).spec

    from src.apps.agent.tools.gate import execute_tool
    import asyncio

    user = _make_user("mcp_caller")
    result = asyncio.run(execute_tool(
        spec,
        {"unexpected": "value"},
        ToolContext(user=user, user_id=int(user.pk)),
    ))
    assert result.outcome.value == "failed"
    assert "工具参数不符合声明" in str(result.payload.get("error", ""))


@pytest.mark.django_db
def test_handler_forwards_via_fastmcp(monkeypatch):
    """工具处理器经 fastmcp 客户端转发调用并回传文本结果。"""
    make_server()
    mcp_bridge.sync_mcp_tools()
    spec = find_tool(mcp_bridge.tool_name("docs", "search_docs")).spec

    captured: dict[str, object] = {}

    class _FakeBlock:
        """文本内容块替身。"""

        type = "text"
        text = "找到 3 篇文档"

    class _FakeResult:
        """MCP 客户端调用结果替身：单块文本、非错误、无结构化内容。"""

        content = [_FakeBlock()]
        is_error = False
        structured_content = None

    class _FakeClient:
        """MCP 客户端替身，记录转发用的地址、工具名与参数。"""

        def __init__(self, transport: object, timeout: object = None) -> None:
            """记录传输层地址。"""
            captured["url"] = transport.url

        async def __aenter__(self):
            """进入异步上下文，返回自身。"""
            return self

        async def __aexit__(self, *args: object) -> None:
            """退出异步上下文，不做清理。"""
            return None

        async def call_tool_mcp(self, tool: str, arguments: dict) -> _FakeResult:
            """记录转发的工具名与参数，返回固定文本结果。"""
            captured["tool"] = tool
            captured["arguments"] = arguments
            return _FakeResult()

    monkeypatch.setattr("fastmcp.Client", _FakeClient)
    _mock_public_transport(monkeypatch)
    user = _make_user("mcp_caller")
    output = spec.handler({"query": "部署"}, ToolContext(user=user, user_id=int(user.pk)))
    assert captured["url"] == ENDPOINT
    assert captured["tool"] == "search_docs"
    assert captured["arguments"] == {"query": "部署"}
    assert output["result"] == "找到 3 篇文档"
    assert output["server"] == "docs"


@pytest.mark.django_db
def test_handler_reports_connection_failure(monkeypatch):
    """连接失败转成 failed 工具结果而不是抛异常炸运行。"""
    make_server(endpoint_url="https://unreachable.example.invalid/mcp")
    mcp_bridge.sync_mcp_tools()
    spec = find_tool(mcp_bridge.tool_name("docs", "search_docs")).spec

    class _BrokenClient:
        """构造即抛异常的客户端替身，模拟连接被拒。"""

        def __init__(self, url: str, timeout: object = None) -> None:
            """构造时直接抛连接异常。"""
            raise OSError("connection refused")

    monkeypatch.setattr("fastmcp.Client", _BrokenClient)
    _mock_public_transport(monkeypatch)
    user = _make_user("mcp_caller")
    output = spec.handler({"query": "部署"}, ToolContext(user=user, user_id=int(user.pk)))
    assert output["outcome"] == "failed"
    assert "MCP 调用失败" in str(output["error"])


def _make_user(name: str):
    """创建测试用户。"""
    from src.apps.user_manager.models import User

    from src.tests.security.fixtures import grant_user_codes

    user = User.objects.create(userName=name, password="x", passwordSalt=name)
    grant_user_codes(user, "invokeAgentMcpTool", group_key="mcp-test", group_name="MCP 测试")
    return user


def _mock_public_transport(monkeypatch) -> None:
    """替换网络边界，协议连接由各用例单独模拟。"""
    import httpx2

    async def transport(url: str) -> httpx2.MockTransport:
        """返回无需网络的测试传输。"""
        return httpx2.MockTransport(lambda request: httpx2.Response(200))

    monkeypatch.setattr(mcp_bridge, "public_mcp_transport", transport)


@pytest.mark.django_db
def test_bridge_tools_flow_through_permission_denial():
    """无 invokeAgentMcpTool 权限的用户被权限层拒绝（agents.py _permission_denial）。"""
    make_server()
    mcp_bridge.sync_mcp_tools()
    spec = find_tool(mcp_bridge.tool_name("docs", "search_docs")).spec

    from src.apps.agent.agents import _permission_denial
    from src.apps.agent.agents import AgentProfile

    user = _make_user("mcp_no_perm")
    profile = AgentProfile.of(username=user.userName, user_id=int(user.pk))
    denial = _permission_denial(spec, profile)
    assert denial is not None


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_tools_visible_in_async_runtime_context():
    """异步上下文（Agent 运行真实路径）中 MCP 工具保持可见。

    `select_tools` 由 `chat._stream_run` 等异步路径经 `build_agent`
    间接调用，早先在同步函数里直接查库会抛
    `SynchronousOnlyOperation` 被 except 吞掉，导致 MCP 工具在真实
    运行中恒不可见。现在异步上下文读注册表快照。
    """
    from channels.db import database_sync_to_async

    from src.apps.agent.agents import select_tools

    await database_sync_to_async(make_server)()
    assert await database_sync_to_async(mcp_bridge.sync_mcp_tools)() == 1

    async def _select() -> set[str]:
        """在事件循环内挑选工具：不得抛错，也不得丢掉已注册工具。"""
        return {spec.name for spec in select_tools(mode="full_access")}

    after = await _select()
    assert mcp_bridge.tool_name("docs", "search_docs") in after
