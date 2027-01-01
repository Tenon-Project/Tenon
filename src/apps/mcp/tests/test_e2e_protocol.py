"""MCP 端到端协议单测——真实 SDK 客户端 × McpHttpRouter × 真工具执行。

链路：``streamable_http_client``（真实 MCP 客户端，``httpx2.ASGITransport``
内存打 ``McpHttpRouter``——与生产 ``Tenon/asgi.py`` 的分派同形）→
Bearer 鉴权（router 解析）→ ``tools/list``（防枚举投影）/ ``tools/call``
（gate 真实执行）→ 结果归一。

DB 形态：回调执行经 sync_to_async 线程走 ORM（审计行/planned 投影）——
挂 ``django_db(transaction=True)``（探针验证的线程模型硬约束）。
"""
from __future__ import annotations

import asyncio
import json

import httpx2
import pytest
from mcp.client.session import ClientSession
from mcp.client.streamable_http import streamable_http_client

from src.apps.agent.models import AgentToolCall, ToolCallStatus
from src.apps.agent.tools import registry
from src.apps.agent.tools.base import RiskLevel
from src.apps.core.api_key.models import ApiKey
from src.apps.core.api_key.services import mcp_tokens
from src.apps.mcp.asgi_router import McpHttpRouter
from src.apps.mcp.services import catalog as cat
from src.apps.mcp.tests import conftest as tc
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db(transaction=True)


def _fallback_app(scope, receive, send):
    """MCP 路由器分派外路径的兜底 ASGI 应用（直接返回 404 JSON）。

    Args:
        scope: ASGI 请求作用域字典。
        receive: ASGI 接收回调。
        send: ASGI 发送回调。

    Returns:
        发送 404 响应的协程对象。
    """

    async def _run() -> None:
        """发送固定 404 JSON 响应。"""
        await send(
            {
                "type": "http.response.start",
                "status": 404,
                "headers": [(b"content-type", b"application/json")],
            }
        )
        await send({"type": "http.response.body", "body": b'{"error": "not_found"}', "more_body": False})

    return _run()


def _issue_token_for(key: ApiKey, subject: User, level: str) -> str:
    """签发指定凭据与风险档位的真实 MCP 令牌。

    Args:
        key: 关联的 ``ApiKey`` 实例。
        subject: 执行主体用户。
        level: 目标风险档位名称。

    Returns:
        签发后的 HS256 JWT 字符串。
    """
    return mcp_tokens.issue_token(
        client_id=key.client_id,
        subject_user_id=int(subject.pk),
        username=str(subject.userName),
        scope_str=mcp_tokens.scopes_for_level(level, str(key.risk_max)),
        ttl_minutes=60,
        key_version=int(key.version),
    )


def _authorize(tool_token: str) -> dict:
    """构造带 Bearer 认证头的请求参数字典。

    Args:
        tool_token: MCP 访问令牌原文。

    Returns:
        包含 ``headers`` 的字典。
    """
    return {"headers": {"Authorization": f"Bearer {tool_token}"}}


def _auth_client(tool_token: str) -> "httpx2.AsyncClient":
    """创建通过 ASGI 内存传输直连 MCP 路由器的异步客户端。

    Args:
        tool_token: MCP 访问令牌原文。

    Returns:
        预置 Bearer 请求头的 ``httpx2.AsyncClient`` 实例。
    """
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=_ROUTER_GLOBAL),
        headers={"Authorization": f"Bearer {tool_token}"},
    )


_ROUTER_GLOBAL: McpHttpRouter | None = None


class TestEndToEndMcpProtocol:
    """initialize → list_tools → call_tool 全链（客户端视角）。"""

    @pytest.fixture(autouse=True)
    def _setup(self, mcp_tool_guard, mcp_cache):
        """初始化并清理模块级测试 MCP 路由器。

        Args:
            mcp_tool_guard: 工具注册表快照保护 fixture。
            mcp_cache: 缓存隔离 fixture。

        Yields:
            ``None``，负责路由器生命周期收尾。
        """
        global _ROUTER_GLOBAL
        _ROUTER_GLOBAL = McpHttpRouter(_fallback_app)
        yield
        _ROUTER_GLOBAL = None

    def test_read_tool_end_to_end_success(self) -> None:
        """READ：list 可见 + call 成功；执行事实 = 服务端派生的 subject 身份。"""
        subject = tc._new_subject("e2e-read")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, risk_max="system", name="e2e-read-key")
        token = _issue_token_for(key, subject, level="write")
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (tc._call_spec("e2e_read", RiskLevel.READ, handler=tc._read_handler),),
        )

        async def drive() -> dict:
            """驱动真实 MCP 客户端完成初始化、列举与调用。

            Returns:
                工具返回体解析后的字典。
            """
            async with _auth_client(token) as client:
                async with streamable_http_client(
                    "http://mcp-test-panel.local/api/mcp", http_client=client
                ) as streams:
                    rd, wr = streams
                    async with ClientSession(rd, wr) as session:
                        info = await session.initialize()
                        assert info.server_info.name == cat.SERVER_NAME
                        names = {t.name for t in (await session.list_tools()).tools}
                        assert "e2e_read" in names
                        invalid = await session.call_tool("e2e_read", arguments={"value": 4, "unrecognized": True})
                        assert invalid.is_error
                        hint = invalid.content[0].text
                        assert not hint.startswith("{")
                        assert "value must have type string, but received integer" in hint
                        assert "unrecognized is not accepted" in hint
                        res = await session.call_tool("e2e_read", arguments={"value": "wire"})
                        assert res.is_error is False, f"call 失败: {res.content}"
                        return json.loads(res.content[0].text)

        body = asyncio.run(drive())
        assert body["echo"] == "ok"
        assert body["user_id"] == int(subject.pk)
        assert body["username"] == str(subject.userName)
        # 审计行落终态（planned → completed；跨模块事实：MCP 调用进 agent 审计面）
        assert AgentToolCall.objects.filter(
            tool_name="e2e_read",
            metadata__mcp_client_id=key.client_id,
            status=ToolCallStatus.COMPLETED,
        ).exists()

    def test_write_tool_end_to_end_execute(self) -> None:
        """验证 WRITE 工具经完整 MCP 协议链路执行成功。"""
        subject = tc._new_subject("e2e-write")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, risk_max="system", name="e2e-write-key")
        token = _issue_token_for(key, subject, level="write")
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (tc._call_spec("e2e_write", RiskLevel.WRITE, handler=tc._write_handler),),
        )

        async def drive():
            """驱动客户端调用 WRITE 测试工具。

            Returns:
                工具返回体解析后的字典。
            """
            async with _auth_client(token) as client:
                async with streamable_http_client(
                    "http://mcp-test-panel.local/api/mcp", http_client=client
                ) as streams:
                    async with ClientSession(*streams[:2]) as session:
                        await session.initialize()
                        res = await session.call_tool("e2e_write", arguments={"value": "x"})
                        assert res.is_error is False
                        return json.loads(res.content[0].text)

        body = asyncio.run(drive())
        assert body["echo"] == "written"

    def test_client_can_delegate_check_and_cancel(self, monkeypatch):
        from src.apps.mcp.services import delegation

        subject = tc._new_subject("e2e-delegate")
        tc._grant_use_agent(subject)
        key, _ = tc._make_api_key(subject, subject, risk_max="write", name="e2e-delegate-key")
        token = _issue_token_for(key, subject, level="write")
        sent = []
        monkeypatch.setattr(delegation.TaskQueue, "enqueue", lambda **kwargs: sent.append(kwargs))

        async def drive():
            async with _auth_client(token) as client:
                async with streamable_http_client("http://mcp-test-panel.local/api/mcp", http_client=client) as streams:
                    async with ClientSession(*streams[:2]) as session:
                        await session.initialize()
                        names = {tool.name for tool in (await session.list_tools()).tools}
                        assert set(delegation.OPERATIONS) <= names
                        async def call(name, arguments):
                            response = await session.call_tool(name, arguments=arguments)
                            assert not response.is_error, response.content
                            return json.loads(response.content[0].text)

                        result = await call("agent_delegate", {"task": "检查日志", "request_id": "wire"})
                        assert result["status"] == "queued"
                        task = {"agent_task_id": result["agent_task_id"]}
                        assert (await call("agent_task_status", task))["session_id"] == result["session_id"]
                        assert (await call("agent_task_cancel", task))["status"] == "cancelled"

        asyncio.run(drive())
        assert len(sent) == 1
        assert delegation.handle_delegation(sent[0]["payload"]) == {"skipped": True}

    def test_low_token_cannot_see_danger_tool(self) -> None:
        """防枚举：write 档 token 的 list 不含 DANGER 工具（低档不可见）。"""
        subject = tc._new_subject("e2e-enum")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, risk_max="system", name="e2e-enum-key")
        token = _issue_token_for(key, subject, level="write")
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (
                tc._call_spec("e2e_read", RiskLevel.READ, handler=tc._read_handler),
                tc._call_spec("e2e_danger", RiskLevel.DANGER, handler=tc._danger_handler),
            ),
        )

        async def drive():
            """驱动客户端获取当前身份可见的工具名集合。

            Returns:
                可见工具名称集合。
            """
            async with _auth_client(token) as client:
                async with streamable_http_client(
                    "http://mcp-test-panel.local/api/mcp", http_client=client
                ) as streams:
                    async with ClientSession(*streams[:2]) as session:
                        await session.initialize()
                        return {t.name for t in (await session.list_tools()).tools}

        names = asyncio.run(drive())
        assert "e2e_read" in names
        assert "e2e_danger" not in names

    def test_call_unknown_tool_returns_error_result(self) -> None:
        """未知工具：协议内 is_error（不泄漏是否为高档工具）。"""
        subject = tc._new_subject("e2e-unk")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, risk_max="system", name="e2e-unk-key")
        token = _issue_token_for(key, subject, level="system")
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (tc._call_spec("e2e_read", RiskLevel.READ, handler=tc._read_handler),),
        )

        async def drive():
            """驱动客户端调用不存在的工具并解析错误响应体。

            Returns:
                错误响应 JSON 字典。
            """
            async with _auth_client(token) as client:
                async with streamable_http_client(
                    "http://mcp-test-panel.local/api/mcp", http_client=client
                ) as streams:
                    async with ClientSession(*streams[:2]) as session:
                        await session.initialize()
                        res = await session.call_tool("ghost_tool", arguments={})
                        assert res.is_error is True
                        return json.loads(res.content[0].text)

        body = asyncio.run(drive())
        assert body["error"] == "tool_not_found"


def _asgi_post(
    router: McpHttpRouter,
    *,
    token: str = "",
    path: str = "/api/mcp",
    body: bytes = b"{}",
    method: str = "POST",
    host: str = "mcp-test-panel.local",
) -> tuple[int, bytes, list[tuple[bytes, bytes]]]:
    """直发一条 ASGI 请求并返回响应三元组。

    Args:
        router: 目标 MCP ASGI 路由器。
        token: 可选的 Bearer 令牌。
        path: 请求路径。
        body: 请求体字节。
        method: HTTP 方法名。
        host: HTTP ``Host`` 头值。

    Returns:
        三元组 ``(status, body, headers)``。
    """
    events: list[dict] = []

    async def receive() -> dict:
        """返回预设的单帧 HTTP 请求体消息。

        Returns:
            ASGI ``http.request`` 消息字典。
        """
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: dict) -> None:
        """收集路由器发出的 ASGI 响应事件。

        Args:
            message: ASGI 响应消息字典。
        """
        events.append(message)

    async def drive() -> None:
        """构造 ASGI scope 并触发路由器处理。"""
        headers = [(b"host", host.encode())]
        if token:
            headers.append((b"authorization", f"Bearer {token}".encode()))
        scope = {
            "type": "http",
            "method": method,
            "scheme": "http",
            "path": path,
            "headers": headers,
            "query_string": b"",
        }
        await router(scope, receive, send)

    asyncio.run(drive())
    assert events and events[0]["type"] == "http.response.start"
    payload = b"".join(e.get("body", b"") for e in events[1:] if e["type"] == "http.response.body")
    return int(events[0]["status"]), payload, list(events[0].get("headers", []))


def _header(headers: list[tuple[bytes, bytes]], name: str) -> str:
    """按大小写不敏感名称从响应头列表读取值。

    Args:
        headers: ASGI 响应头二元组列表。
        name: 目标响应头名称。

    Returns:
        解码后的响应头值；未命中时返回空串。
    """
    for k, v in headers:
        if k.lower() == name.lower().encode():
            return v.decode("latin-1")
    return ""


class TestRouterGateSemantics:
    """HTTP 门禁：401/405/429 + WWW-Authenticate/Retry-After 逐字段。"""

    @pytest.fixture()
    def router(self, mcp_cache):
        """构造绑定兜底应用的 MCP HTTP 路由器。

        Args:
            mcp_cache: 缓存隔离 fixture。

        Returns:
            ``McpHttpRouter`` 实例。
        """
        return McpHttpRouter(_fallback_app)

    def test_non_post_is_405(self, router) -> None:
        """验证 ``/api/mcp`` 非 POST 方法返回 405。

        Args:
            router: MCP 路由器 fixture。
        """
        status, _body, _hdr = _asgi_post(router, method="GET")
        assert status == 405

    def test_missing_bearer_is_401_with_resource_metadata(self, router) -> None:
        """验证缺失 Bearer 头返回 401 并携带发现端点元数据。

        Args:
            router: MCP 路由器 fixture。
        """
        status, body, hdr = _asgi_post(router, method="POST")
        assert status == 401
        assert b"invalid_token" in body
        www = _header(hdr, "www-authenticate")
        assert www.startswith("Bearer resource_metadata=")
        assert "oauth-protected-resource" in www

    def test_web_jwt_is_401(self, router) -> None:
        """验证 Web JWT 访问 MCP 入口返回 401。

        Args:
            router: MCP 路由器 fixture。
        """
        import jwt as pyjwt

        from src.util.jwtUtils import JWT_SECRET

        web = pyjwt.encode(
            {"type": "web", "jti": "z_gate", "exp": 9999999999, "iat": 1},
            JWT_SECRET,
            algorithm="HS512",
        )
        status, _body, _hdr = _asgi_post(router, token=str(web), method="POST")
        assert status == 401

    def test_revoked_credential_token_is_401(self, router) -> None:
        """凭据吊销：已签 base token 立即 401（复查层）。"""
        subject = tc._new_subject("gate-rev")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="gate-rev-key")
        token = _issue_token_for(key, subject, level="write")
        key.is_active = False
        key.save(update_fields=["is_active", "updated_at"])
        mcp_tokens.invalidate_token_state(key.client_id)
        status, _body, _hdr = _asgi_post(router, token=token, method="POST")
        assert status == 401

    def test_rate_limit_429_with_retry_after(self, router) -> None:
        """速率窗打满：第二条起 429 + Retry-After（数值）。"""
        subject = tc._new_subject("gate-rate")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(
            subject, subject, risk_max="system", name="gate-rate-key", rate_limit=1
        )
        token = _issue_token_for(key, subject, level="write")
        body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()
        s1, _b1, _h1 = _asgi_post(router, token=token, body=body)
        assert s1 != 429, f"第一条不应限流: {s1}"
        s2, b2, h2 = _asgi_post(router, token=token, body=body)
        assert s2 == 429
        assert _header(h2, "retry-after").isdigit()

    def test_task_query_require_get(self, router) -> None:
        """验证 ``/api/mcp/task`` 非 GET 方法返回 405。

        Args:
            router: MCP 路由器 fixture。
        """
        status, _body, _hdr = _asgi_post(router, path="/api/mcp/task", method="POST")
        assert status == 405

    def test_task_query_missing_task_id_is_400(self, router) -> None:
        """验证缺少 ``task_id`` 查询参数时返回 400。

        Args:
            router: MCP 路由器 fixture。
        """
        subject = tc._new_subject("gate-task")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="gate-task-key")
        token = _issue_token_for(key, subject, level="write")
        status, body, _hdr = _asgi_post(router, path="/api/mcp/task", method="GET", token=token)
        assert status == 400
        assert b"task_id" in body

    def test_task_query_via_querystring_ok_and_idor(self, router) -> None:
        """验证任务查询对发起凭据返回 200，对他人或无效凭据返回 404/401。

        Args:
            router: MCP 路由器 fixture。
        """
        import uuid

        from src.apps.workers.task_queue import TaskQueue

        s1 = tc._new_subject("gate-q1")
        tc._grant_use_agent(s1)
        k1, _ = tc._make_api_key(s1, s1, name="gate-q1-key")
        token1 = _issue_token_for(k1, s1, level="write")
        s2 = tc._new_subject("gate-q2")
        tc._grant_use_agent(s2)
        k2, _ = tc._make_api_key(s2, s2, name="gate-q2-key")
        token2 = _issue_token_for(k2, s2, level="write")
        task_id = str(uuid.uuid4())
        TaskQueue.set_result(
            task_id,
            {"status": "ok", "result": {"x": 1}, "scope": {"client_id": k1.client_id, "subject_user_id": int(s1.pk)}},
            ttl=3600,
        )

        def query_post(token: str) -> tuple[int, bytes]:
            """使用指定令牌发起任务查询 GET 请求。

            Args:
                token: Bearer 令牌原文。

            Returns:
                二元组 ``(status, body)``。
            """
            events: list[dict] = []

            async def receive() -> dict:
                """返回空请求体的 ASGI 消息。

                Returns:
                    ASGI ``http.request`` 消息字典。
                """
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message: dict) -> None:
                """收集路由器发出的 ASGI 响应事件。

                Args:
                    message: ASGI 响应消息字典。
                """
                events.append(message)

            async def drive() -> None:
                """构造带查询串的 ASGI scope 并触发路由器处理。"""
                router_mod = router
                scope = {
                    "type": "http",
                    "method": "GET",
                    "scheme": "http",
                    "path": "/api/mcp/task",
                    "headers": [
                        (b"host", b"mcp-test-panel.local"),
                        (b"authorization", f"Bearer {token}".encode()),
                    ],
                    "query_string": f"task_id={task_id}".encode(),
                }
                await router_mod(scope, receive, send)

            asyncio.run(drive())
            payload = b"".join(e.get("body", b"") for e in events[1:] if e["type"] == "http.response.body")
            return int(events[0]["status"]), payload

        st1, body1 = query_post(token1)
        assert st1 == 200
        data = json.loads(body1)["data"]
        assert data["task_id"] == task_id
        assert data["status"] == "ok"
        assert data["result"] == {"x": 1}
        TaskQueue.set_result(
            task_id, {"status": "failed", "error": "invalid_arguments",
                      "message": "jobs[2].id is required. Authorization: Bearer private-token",
                      "scope": {"client_id": k1.client_id, "subject_user_id": int(s1.pk)}}, ttl=3600,
        )
        status, body = query_post(token1)
        assert status == 200
        assert "jobs[2].id is required" in json.loads(body)["data"]["message"]
        assert b"private-token" not in body
        assert b"jobs[2]" not in query_post(token2)[1]

        st2, _body2 = query_post(token2)
        assert st2 == 404  # IDOR：他人凭据 → not_found（不泄漏存在性）

        st3, _body3 = query_post("definitely-not-a-jwt")
        assert st3 == 401  # 坏 token → 认证失败
