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
    """MCP router 分派外路径的兜底（直接 404 JSON，断言不崩溃）。"""

    async def _run() -> None:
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
    """签发该凭据指定档位的真实 MCP token。"""
    return mcp_tokens.issue_token(
        client_id=key.client_id,
        subject_user_id=int(subject.pk),
        username=str(subject.userName),
        scope_str=mcp_tokens.scopes_for_level(level, str(key.risk_max)),
        ttl_minutes=60,
        key_version=int(key.version),
    )


def _authorize(tool_token: str) -> dict:
    """客户端连接时注入 Bearer 头（MCP 客户端无原生鉴权头通道，
    经 ASGI transport 的 request 构造注入）。"""
    return {"headers": {"Authorization": f"Bearer {tool_token}"}}


def _auth_client(tool_token: str) -> "httpx2.AsyncClient":
    return httpx2.AsyncClient(
        transport=httpx2.ASGITransport(app=_ROUTER_GLOBAL),
        headers={"Authorization": f"Bearer {tool_token}"},
    )


_ROUTER_GLOBAL: McpHttpRouter | None = None


class TestEndToEndMcpProtocol:
    """initialize → list_tools → call_tool 全链（客户端视角）。"""

    @pytest.fixture(autouse=True)
    def _setup(self, mcp_tool_guard, mcp_cache):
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
        subject = tc._new_subject("e2e-write")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, risk_max="system", name="e2e-write-key")
        token = _issue_token_for(key, subject, level="write")
        registry.register_tool_specs(
            tc._GUARD_MODULE,
            (tc._call_spec("e2e_write", RiskLevel.WRITE, handler=tc._write_handler),),
        )

        async def drive():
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
    """直发一条 ASGI 请求 → (status, body, headers)。"""
    events: list[dict] = []

    async def receive() -> dict:
        return {"type": "http.request", "body": body, "more_body": False}

    async def send(message: dict) -> None:
        events.append(message)

    async def drive() -> None:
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
    for k, v in headers:
        if k.lower() == name.lower().encode():
            return v.decode("latin-1")
    return ""


class TestRouterGateSemantics:
    """HTTP 门禁：401/405/429 + WWW-Authenticate/Retry-After 逐字段。"""

    @pytest.fixture()
    def router(self, mcp_cache):
        return McpHttpRouter(_fallback_app)

    def test_non_post_is_405(self, router) -> None:
        status, _body, _hdr = _asgi_post(router, method="GET")
        assert status == 405

    def test_missing_bearer_is_401_with_resource_metadata(self, router) -> None:
        status, body, hdr = _asgi_post(router, method="POST")
        assert status == 401
        assert b"invalid_token" in body
        www = _header(hdr, "www-authenticate")
        assert www.startswith("Bearer resource_metadata=")
        assert "oauth-protected-resource" in www

    def test_web_jwt_is_401(self, router) -> None:
        import jwt as pyjwt

        from src.util.jwtUtils import JWT_SECRET

        web = pyjwt.encode(
            {"type": "web", "jti": "z_gate", "exp": 9999999999, "iat": 1},
            JWT_SECRET,
            algorithm="HS256",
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
        status, _body, _hdr = _asgi_post(router, path="/api/mcp/task", method="POST")
        assert status == 405

    def test_task_query_missing_task_id_is_400(self, router) -> None:
        subject = tc._new_subject("gate-task")
        tc._grant_use_agent(subject)
        key, _plain = tc._make_api_key(subject, subject, name="gate-task-key")
        token = _issue_token_for(key, subject, level="write")
        status, body, _hdr = _asgi_post(router, path="/api/mcp/task", method="GET", token=token)
        assert status == 400
        assert b"task_id" in body

    def test_task_query_via_querystring_ok_and_idor(self, router) -> None:
        """task 查询：公开（发起凭据 200）/ 他人 404 / 不存在 404。"""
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
            events: list[dict] = []

            async def receive() -> dict:
                return {"type": "http.request", "body": b"", "more_body": False}

            async def send(message: dict) -> None:
                events.append(message)

            async def drive() -> None:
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

        st2, _body2 = query_post(token2)
        assert st2 == 404  # IDOR：他人凭据 → not_found（不泄漏存在性）

        st3, _body3 = query_post("definitely-not-a-jwt")
        assert st3 == 401  # 坏 token → 认证失败
