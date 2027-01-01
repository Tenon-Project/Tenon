"""使用真实 MCP 协议服务器验证握手、发现和工具结果。"""
from __future__ import annotations

import asyncio

import httpx2
import mcp_types as types
import pytest
from mcp.server.lowlevel import Server
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from starlette.applications import Starlette
from starlette.routing import Mount

from src.apps.agent.tools import mcp_bridge
from src.apps.agent.services.mcp_transport import PublicMcpTransport
from src.apps.core.validation.network_rules import ResolvedOutboundUrl


@pytest.mark.parametrize("kind", ["text", "error", "structured", "json-text"])
def test_real_mcp_handshake_and_tool_result(monkeypatch, kind: str) -> None:
    """客户端与 SDK 服务端真实交换 JSON-RPC，不模拟工具调用。"""
    seen: list[tuple[str, object]] = []

    async def list_tools(context: object, params: object) -> types.ListToolsResult:
        """发现真实工具参数声明。"""
        seen.append(("list", None))
        return types.ListToolsResult(tools=[types.Tool(name="echo", description="回显", input_schema={"type": "object", "properties": {"text": {"type": "string"}}, "required": ["text"]})])

    async def call_tool(context: object, params: types.CallToolRequestParams) -> types.CallToolResult:
        """返回成功内容或 MCP 协议级错误结果。"""
        seen.append((params.name, params.arguments))
        if kind == "structured":
            return types.CallToolResult(content=[], structured_content={"count": 3, "nested": {"token": "synthetic-secret"}})
        text = '{"token":"synthetic-secret","count":3}' if kind == "json-text" else str(params.arguments["text"])
        return types.CallToolResult(content=[types.TextContent(type="text", text=text)], is_error=kind == "error")

    server = Server("agent-protocol-acceptance", on_list_tools=list_tools, on_call_tool=call_tool)
    manager = StreamableHTTPSessionManager(server, stateless=True, json_response=True)

    app = Starlette(routes=[Mount("/mcp", app=manager.handle_request)])

    async def network(url: str) -> PublicMcpTransport:
        """为测试提供固定公网地址，实际协议由内存 ASGI 承载。"""
        transport = PublicMcpTransport(ResolvedOutboundUrl(host="mcp.example.invalid", address="93.184.215.14", port=443, url=url, scheme="https"))
        await transport.inner.aclose()
        transport.inner = httpx2.ASGITransport(app=app)
        return transport

    monkeypatch.setattr(mcp_bridge, "public_mcp_transport", network)
    async def run() -> None:
        """在会话管理器运行期间验证真实客户端。"""
        async with manager.run():
            from src.apps.agent.services.mcp_discovery import _http_tools

            entries = await _http_tools("https://mcp.example.invalid/mcp/", {})
            assert [item.name for item in entries] == ["echo"]
            assert entries[0].input_schema["required"] == ["text"]
            if kind == "error":
                with pytest.raises(ValueError, match="执行失败"):
                    await mcp_bridge._invoke_mcp_tool("https://mcp.example.invalid/mcp/", "echo", {"text": "协议验收"}, {})
            else:
                result = await mcp_bridge._invoke_mcp_tool("https://mcp.example.invalid/mcp/", "echo", {"text": "协议验收"}, {})
                if kind == "text":
                    assert result == "协议验收"
                else:
                    assert '"count": 3' in result
                    assert "synthetic-secret" not in result
                    assert "REDACTED" in result
    asyncio.run(run())
    assert ("echo", {"text": "协议验收"}) in seen
