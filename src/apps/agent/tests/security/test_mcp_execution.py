"""MCP 注册生命周期、网络边界和失效执行回归。"""
from __future__ import annotations

import asyncio
import re
import time
from concurrent.futures import ThreadPoolExecutor
from threading import BoundedSemaphore, Event

import httpx2
import pytest

from src.apps.agent.models import AgentMcpServer
from src.apps.agent.services.mcp_schema import validate_mcp_schema
from src.apps.agent.services.mcp_transport import MAX_RESPONSE_BYTES, PublicMcpTransport
from src.apps.agent.tools import mcp_bridge
from src.apps.agent.tools.base import ToolContext
from src.apps.agent.tools.registry import all_tool_specs, find_tool, replace_tool_namespace
from src.apps.core.validation.network_rules import ResolvedOutboundUrl, SSRFBlockedError
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes


@pytest.fixture
def connection(db) -> AgentMcpServer:
    """创建待同步的有限工具声明，退出时清空动态命名空间。"""
    server = AgentMcpServer.objects.create(
        server_key="execution-test", display_name="执行测试", transport_type="http",
        endpoint_url="https://mcp.example.invalid/mcp",
        metadata={"tools": [{"name": "query", "input_schema": {"type": "object"}}]},
    )
    yield server
    replace_tool_namespace("mcp", {})


def actor(name: str, *, authorized: bool) -> User:
    """创建真实角色权限的 MCP 调用者。"""
    user = User.objects.create(userName=name, password="x", passwordSalt=name)
    if authorized:
        grant_user_codes(user, "invokeAgentMcpTool", group_key="mcp-execution-test", group_name="MCP 执行测试")
    return user


def test_sync_replaces_deleted_disabled_and_changed_tools(connection: AgentMcpServer) -> None:
    """重复同步不重名，变更立即替换，删除后无注册残留。"""
    name = mcp_bridge.tool_name(connection.server_key, "query")
    for _ in range(3):
        assert mcp_bridge.sync_mcp_tools() == 1
        assert find_tool(name) is not None
    connection.metadata = {"tools": [{"name": "updated", "input_schema": {"type": "object"}}]}
    connection.save()
    assert mcp_bridge.sync_mcp_tools() == 1
    assert find_tool(name) is None
    connection.enabled = False
    connection.save()
    assert mcp_bridge.sync_mcp_tools() == 0
    connection.enabled = True
    connection.save()
    assert mcp_bridge.sync_mcp_tools() == 1
    connection.delete()
    assert mcp_bridge.sync_mcp_tools() == 0
    assert not any(spec.category == "mcp" for spec in all_tool_specs())


@pytest.mark.parametrize("change", ["delete", "disable", "version", "stdio"])
def test_retained_handler_cannot_execute_revoked_connection(connection: AgentMcpServer, monkeypatch, change: str) -> None:
    """已构建的运行画像和审批不能继续调用变更前的连接。"""
    user = actor("mcp-authorized", authorized=True)
    mcp_bridge.sync_mcp_tools()
    spec = find_tool(mcp_bridge.tool_name(connection.server_key, "query")).spec
    if change == "delete":
        connection.delete()
    elif change == "disable":
        connection.enabled = False
        connection.save()
    elif change == "version":
        connection.version += 1
        connection.endpoint_url = "https://changed.example.invalid/mcp"
        connection.save()
    else:
        connection.transport_type = "stdio"
        connection.save()

    def forbidden_call(*args: object) -> str:
        """状态拒绝必须先于任何外部调用。"""
        pytest.fail("已失效连接不应触达网络")

    monkeypatch.setattr(mcp_bridge, "_call_mcp_tool", forbidden_call)
    result = spec.handler({}, ToolContext(user=user, user_id=user.pk))
    assert result["outcome"] == "failed"
    assert result["retryable"] is False


def test_handler_rechecks_final_user_permission(connection: AgentMcpServer) -> None:
    """缓存 handler 被直接调用时，缺少最终用户权限仍拒绝。"""
    user = actor("mcp-unauthorized", authorized=False)
    mcp_bridge.sync_mcp_tools()
    spec = find_tool(mcp_bridge.tool_name(connection.server_key, "query")).spec
    with pytest.raises(PermissionError):
        spec.handler({}, ToolContext(user=user, user_id=user.pk))


def test_stdio_runs_only_inside_sandbox(connection: AgentMcpServer, monkeypatch) -> None:
    """stdio 连接注册工具，但执行只在沙箱容器内，宿主绝不起进程。"""
    from src.apps.agent.services import mcp_sandbox

    connection.transport_type = "stdio"
    connection.metadata = {"tools": [{"name": "query", "input_schema": {"type": "object"}}], "command": ["server-mcp"]}
    connection.save()
    assert mcp_bridge.sync_mcp_tools() == 1

    # 未配置沙箱镜像：执行明确失败，不出现任何宿主子进程。
    monkeypatch.delenv(mcp_sandbox.IMAGE_ENV, raising=False)
    spec = next(spec for spec in all_tool_specs() if spec.name.startswith("mcp_"))
    owner = actor("stdio-owner", authorized=True)
    result = spec.handler({}, ToolContext(user=owner, user_id=owner.pk))
    assert result["outcome"] == "failed"
    assert "沙箱" in str(result.get("error", ""))


@pytest.mark.parametrize("schema", [
    {"type": "array"}, {"type": "object", "properties": "invalid"},
    {"type": "object", "$ref": "https://private.invalid/schema"},
    {"type": "object", "$dynamicRef": "file:///etc/passwd"},
    {"type": "object", "properties": {"q": {"type": "string", "pattern": "^(a+)+$"}}},
    {"type": "object", "patternProperties": {".*": {"type": "string"}}},
    {"type": "object", "$ref": "#"},
    {"type": "object", "unevaluatedProperties": False},
    {"type": "object", "properties": {"q": {"type": "array", "unevaluatedItems": False}}},
    {"type": "object", "properties": {"q": {"type": "string", "contentSchema": {"$ref": "https://private.invalid/schema"}}}},
    {"type": "object", "properties": {"q": {"type": "string", "contentSchema": {"pattern": "^(a+)+$"}}}},
    {"type": "object", "$schema": "http://json-schema.org/draft-07/schema#"},
])
def test_unsafe_schema_is_rejected(schema: dict[str, object]) -> None:
    """模型参数声明不能加载外部资源或使用非法结构。"""
    with pytest.raises(ValueError):
        validate_mcp_schema(schema)


def test_unspecified_fields_are_closed_by_default() -> None:
    """未写开放字段时按有限对象校验，显式开放映射仍可用。"""
    from jsonschema import Draft202012Validator

    for schema in ({}, {"type": "object"}, {"type": "object", "properties": {"nested": {"type": "object"}}}):
        validator = Draft202012Validator(validate_mcp_schema(schema))
        assert not validator.is_valid({"unexpected": "value"})
    assert Draft202012Validator(validate_mcp_schema({"type": "object", "additionalProperties": {"type": "string"}})).is_valid({"expected-map": "value"})


def test_schema_keyword_names_are_valid_parameter_names() -> None:
    """参数名称和示例数据里的 Schema 同名键不当作校验关键字。"""
    schema = {"type": "object", "properties": {"pattern": {"type": "string"}, "$ref": {"type": "string"}}, "examples": [{"pattern": "text", "type": "object"}]}
    result = validate_mcp_schema(schema)
    assert result["properties"]["pattern"] == {"type": "string"}
    assert result["examples"] == schema["examples"]
    assert "additionalProperties" not in schema


def test_schema_input_product_is_rejected_before_validation(connection: AgentMcpServer, monkeypatch) -> None:
    """组合 Schema 与长数组的乘积在同步校验前被有界预算拒绝。"""
    from src.apps.agent.tools.gate import execute_tool

    connection.metadata = {"tools": [{"name": "query", "input_schema": {"type": "object", "properties": {"q": {"type": "array", "allOf": [{"items": {"type": "integer"}}] * 16}}}}]}
    connection.save()
    mcp_bridge.sync_mcp_tools()
    spec = find_tool(mcp_bridge.tool_name(connection.server_key, "query")).spec

    def forbidden_validation(*args: object, **kwargs: object) -> object:
        """超限请求不进入潜在高成本的校验器。"""
        pytest.fail("超限请求不应执行 Schema 校验")

    monkeypatch.setattr("jsonschema.Draft202012Validator.iter_errors", forbidden_validation)
    user = actor("budget-caller", authorized=True)
    result = asyncio.run(execute_tool(spec, {"q": [0] * 21000}, ToolContext(user=user, user_id=user.pk)))
    assert result.outcome.value == "failed"
    assert "校验规模" in result.payload["error"]


def test_tool_names_are_model_compatible_and_collision_resistant() -> None:
    """最长连接名、Unicode 和分隔符仍产生有限且唯一的函数名。"""
    names = [mcp_bridge.tool_name("a" * 100, name) for name in ("检索", "search.docs", "search_docs", "x" * 200)]
    assert len(set(names)) == len(names)
    assert all(re.fullmatch(r"[a-zA-Z0-9_-]{1,64}", name) for name in names)


def test_registry_replacement_is_atomic_for_readers() -> None:
    """并发读取只得到完整快照，失败替换不移除旧声明。"""
    from src.apps.agent.tools.base import RiskLevel, ToolSpec

    specs = tuple(ToolSpec(name=f"mcp_atomic_{index}", description="测试", parameters_schema={"type": "object"}, risk_level=RiskLevel.WRITE) for index in range(10))

    def replace() -> None:
        """重复替换同一动态命名空间。"""
        for _ in range(100):
            replace_tool_namespace("mcp-atomic", {"mcp-atomic:test": specs})

    def read() -> None:
        """不允许观察到半批工具。"""
        for _ in range(500):
            count = sum(spec.name.startswith("mcp_atomic_") for spec in all_tool_specs())
            assert count in {0, 10}

    try:
        with ThreadPoolExecutor(max_workers=3) as pool:
            futures = [pool.submit(replace), pool.submit(read), pool.submit(read)]
            for future in futures:
                future.result()
        with pytest.raises(ValueError):
            replace_tool_namespace("mcp-atomic", {"mcp-atomic:test": (specs[0], specs[0])})
        assert find_tool("mcp_atomic_9") is not None
    finally:
        replace_tool_namespace("mcp-atomic", {})


def target() -> ResolvedOutboundUrl:
    """提供固定公网解析结果。"""
    return ResolvedOutboundUrl(host="mcp.example.invalid", address="93.184.215.14", port=443, url="https://mcp.example.invalid/mcp", scheme="https")


@pytest.mark.parametrize("url", ["https://127.0.0.1/mcp", "http://mcp.example.invalid/mcp", "https://other.invalid/mcp", "https://mcp.example.invalid:444/mcp", "https://user:pass@mcp.example.invalid/mcp"])
def test_transport_rejects_changed_origin(url: str) -> None:
    """重定向和 SSE 回传端点不能切换到其他源。"""
    async def run() -> None:
        """在异步传输层验证目标。"""
        async with PublicMcpTransport(target()) as transport:
            with pytest.raises(SSRFBlockedError):
                await transport.handle_async_request(httpx2.Request("GET", url))
    asyncio.run(run())


def test_transport_pins_ip_preserves_host_and_sni() -> None:
    """网络层只收到已验证 IP，TLS 和 HTTP 仍校验原始域名。"""
    async def run() -> None:
        """拦截最终网络请求。"""
        async with PublicMcpTransport(target()) as transport:
            def capture(request: httpx2.Request) -> httpx2.Response:
                """断言传入最终连接池的地址。"""
                assert request.url.host == target().address
                assert request.headers["Host"] == "mcp.example.invalid"
                assert request.headers["Accept-Encoding"] == "identity"
                assert request.extensions["sni_hostname"] == "mcp.example.invalid"
                return httpx2.Response(200, content=b"ok")
            await transport.inner.aclose()
            transport.inner = httpx2.MockTransport(capture)
            response = await transport.handle_async_request(httpx2.Request("POST", target().url, content=b"{}"))
            assert await response.aread() == b"ok"
    asyncio.run(run())


def test_transport_limits_response_and_rejects_compression() -> None:
    """超大响应及压缩炸弹在交给 MCP 解析前拒绝。"""
    async def run() -> None:
        """执行超限响应检查。"""
        for headers, body in [({}, b"x" * (MAX_RESPONSE_BYTES + 1)), ({"Content-Encoding": "gzip"}, b"compressed")]:
            async with PublicMcpTransport(target()) as transport:
                await transport.inner.aclose()
                transport.inner = httpx2.MockTransport(lambda request: httpx2.Response(200, headers=headers, stream=httpx2.ByteStream(body)))
                with pytest.raises(ValueError):
                    response = await transport.handle_async_request(httpx2.Request("GET", target().url))
                    await response.aread()
    asyncio.run(run())


def test_dns_timeout_does_not_wait_for_default_executor(monkeypatch) -> None:
    """同步包装器超时不等待正在进行的系统 DNS 调用结束。"""
    from fastmcp import Client
    from src.apps.agent.services import mcp_transport

    entered = Event()
    release = Event()
    finished = Event()

    def slow_dns(*args: object, **kwargs: object) -> ResolvedOutboundUrl:
        """模拟有界线程池内仍在等待系统解析。"""
        entered.set()
        release.wait(timeout=2)
        finished.set()
        return target()

    monkeypatch.setattr(mcp_transport, "resolve_outbound_url", slow_dns)
    monkeypatch.setattr(mcp_transport, "DNS_TIMEOUT_SECONDS", 0.03)
    started = time.monotonic()
    try:
        with pytest.raises(TimeoutError):
            mcp_bridge._call_mcp_tool(target().url, "query", {}, {})
        assert entered.is_set()
        assert not finished.is_set()
        assert time.monotonic() - started < 0.5
    finally:
        release.set()
        assert finished.wait(timeout=2)


def test_dns_capacity_is_bounded(monkeypatch) -> None:
    """解析槽位耗尽后立即拒绝，不向线程池无限排队。"""
    from src.apps.agent.services import mcp_transport

    monkeypatch.setattr(mcp_transport, "_DNS_SLOTS", BoundedSemaphore(0))
    with pytest.raises(SSRFBlockedError, match="请求过多"):
        asyncio.run(mcp_transport.public_mcp_transport(target().url))


@pytest.mark.parametrize("url", ["http://example.com/mcp", "https://user:password@example.com/mcp"])
def test_public_connection_rejects_plaintext_and_credential_targets(url: str, monkeypatch) -> None:
    """公网解析入口拒绝明文 http 与 URL 凭据（IP 归属不做限制）。"""
    from src.apps.agent.services.mcp_transport import public_mcp_transport

    from src.apps.agent.services import mcp_endpoint
    from types import SimpleNamespace

    monkeypatch.setattr(mcp_endpoint, "resolve_outbound_url", lambda url: SimpleNamespace(scheme="http", address="8.8.8.8"))
    with pytest.raises(SSRFBlockedError):
        asyncio.run(public_mcp_transport(url))


def test_user_scoped_connections_stay_isolated_by_owner(db) -> None:
    """两个用户的同名个人连接各自注册，handler 只放行自己的连接。"""
    replace_tool_namespace("mcp", {})
    owner_a = actor("mcp-owner-a", authorized=True)
    owner_b = actor("mcp-owner-b", authorized=True)
    for index, owner in enumerate((owner_a, owner_b)):
        AgentMcpServer.objects.create(
            server_key=f"shared-name", display_name="同名个人连接", transport_type="http",
            endpoint_url=f"https://owner-{index}.example.invalid/mcp",
            scope="user", owner=owner,
            metadata={"tools": [{"name": "query", "input_schema": {"type": "object"}}]},
        )
    assert mcp_bridge.sync_mcp_tools() == 2
    specs = {spec.name: spec for spec in all_tool_specs() if spec.name.startswith("mcp_")}
    assert len(specs) == 2

    name_a = mcp_bridge.tool_name("shared-name", "query", owner_user_id=owner_a.pk)
    name_b = mcp_bridge.tool_name("shared-name", "query", owner_user_id=owner_b.pk)
    assert name_a != name_b and name_a in specs and name_b in specs

    # B 的身份触发 A 的处理器：owner 维度在执行时复核，直接拒绝。
    with pytest.raises(PermissionError):
        specs[name_a].handler({}, ToolContext(user=owner_b, user_id=owner_b.pk))
