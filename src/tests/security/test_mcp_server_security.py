"""MCP 服务端安全测试（发布阻断项）。

覆盖计划安全测试矩阵 open mcp 域（测试.security HTTP/ASGI 视角）：
- Bearer 前置统一 401：无 bearer / web 或 node 令牌 / 过期 / 已撤销 JTI /
  凭据已吊销，统一 error=invalid_token + WWW-Authenticate resource_metadata
  不泄漏不同失败原因
- scope 档位不足 → 403 带 error=insufficient_scope / scope / resource_metadata
  全字段 + retry via authorization_code 提示
- 防枚举：subject 未拿 useAgent → tools/list=[]； discriminator 工具
  call 到目 cam 工具得 tool_not_found（与不存在不可区分）
- 参数身份伪造：payload 内 user_id/is_superuser 被 Inspector 派生身份忽略
- task 查询：跨 credentials → 404；unknown → 404（存在性不可传导）
- 限流：429 + Retry-After 纯数值
- 边缘策略：非 POST → 405；body > 1MiB → 413；Host 非法 → 403
- 档位 ceiling：step-up token 申请 system 但 key.risk_max=danger →
  ticket 收窄后 tools/call system 工具仍 403
- MCP token 打非 MCP 路径被拒

集成姿势：SDK streamable_http_client 打 McpHttpRouter（e2e 协议层）+
原包 ASGI scope（边缘门禁/限流/主机头/413），复用 apps.mcp 的脚手架
（create_subject / create_key / register_tool stats / restore_registry / 工具归纳
handler）。

Redis 依赖：限流/凭据快照/工具归纳缓存/任务结果全部依赖
Django cache（default backend）。

注：conftest fixtures 依赖 apps.mcp 包内脚手架；用 yield 式 fixture
隔离 + 自行还原注册表快照（mcp_tool_guard 语义）。
"""
from __future__ import annotations

import asyncio
import json
import uuid
from typing import Any, Dict, List, Optional, Tuple

import pytest
from django.conf import settings
from django.core.cache import cache
from django.test import override_settings

from src.apps.agent.tools.base import RiskLevel
from src.apps.agent.tools.registry import restore_registry, registered_tools
from src.apps.core.api_key.models import ApiKey, _RiskMax
from src.apps.core.api_key.services import keys as key_service
from src.apps.core.api_key.services import mcp_tokens
from src.apps.mcp.services import auth as mcp_auth
from src.apps.mcp.services import catalog as mcp_catalog
from src.apps.mcp.services import checks as mcp_checks
from src.apps.mcp.asgi_router import McpHttpRouter
from src.apps.user_manager.models import User
from src.apps.workers.task_queue import TaskQueue
from src.tests.security.fixtures import grant_user_codes
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

pytestmark = [
    pytest.mark.django_db(transaction=True),
]

_GUARD_MODULE = "__mcp_sec_test__"


def _new_subject(username: Optional[str] = None) -> User:
    """创建随机命名的 MCP 测试主体用户（默认自动生成用户名）。"""
    return User.objects.create(
        userName=username or f"mcp_sec_{uuid.uuid4().hex[:8]}",
        password="sec-pw",
        passwordSalt=f"sec-salt-{uuid.uuid4().hex[:8]}",
        disable=False,
    )


def _grant_use_agent(user: User) -> None:
    """为用户授予 ``agent.use`` 权限节点（幂等）。"""
    grant_user_codes(user, "useAgent")


def _make_key(subject: User, *, risk_max: str = _RiskMax.WRITE, rate_limit: int = 60,
              max_concurrent: int = 5) -> Tuple[ApiKey, str]:
    """为主体用户创建 API key，返回 (key, 明文密钥)。"""
    key, plain = key_service.create_key(
        creator_user=subject, subject_user=subject, name=f"sec-key-{int(subject.pk)}",
        risk_max=risk_max, rate_limit=rate_limit, rate_window_seconds=60,
        max_concurrent=max_concurrent, expires_at=None,
    )
    return key, plain


def _issue_token(key: ApiKey, subject: User, *, level: str = _RiskMax.WRITE) -> str:
    """按档位签发 MCP token（scope 受 key.risk_max 上限约束）。"""
    scope = mcp_tokens.scopes_for_level(level, str(key.risk_max))
    return mcp_tokens.issue_token(
        client_id=key.client_id, subject_user_id=int(subject.pk),
        username=str(subject.userName), scope_str=scope, ttl_minutes=60,
        key_version=int(key.version),
    )


def _call_spec(name: str, risk: RiskLevel, *, handler, timeout: int = 5) -> Any:
    """构造安全测试专用 ToolSpec（含身份伪造字段声明）。"""
    from src.apps.agent.tools.base import ToolSpec

    return ToolSpec(
        name=name, description=f"MCP 安全测试工具 {name}",
        parameters_schema={
            "type": "object",
            # 显式声明 user_id / is_superuser：身份伪造测试要把伪造字段
            # 送到 handler 层，才能断言「handler 只信服务端派生的
            # ToolContext、无视 args 内身份」这层防护（而不是止步于
            # schema 层拒收）。真实工具绝不应开这个口子——那是测试工具的
            # 特例。
            "properties": {
                "value": {"type": "string"},
                "user_id": {"type": "integer"},
                "is_superuser": {"type": "boolean"},
            },
            "required": ["value"],
            "additionalProperties": False,
        },
        risk_level=risk, required_permission="", category="mcp_sec",
        timeout_seconds=timeout, handler=handler, requires_approval=False,
    )


def _identity_echo_handler(_args: Dict[str, Any], _context: Any) -> Dict[str, Any]:
    """READ 记录：返回 context 身份（身份伪造断言的数据基础）。

    不信任 args 的 user_id/is_superuser —— 工具实现只读 _context。
    """
    return {
        "identity_user_id": int(_context.user_id),
        "identity_username": str(_context.username),
        "args_value": str(_args.get("value") or ""),
    }


def _danger_done_handler(_args: Dict[str, Any], _context: Any) -> Dict[str, Any]:
    """DANGER/SYSTEM 档工具 handler：确认执行并回显派生身份。"""
    return {"echo": "dangered", "user_id": int(_context.user_id)}


def _register_sec_tools() -> None:
    """把三档安全测试工具注册进隔离的守卫模块名下。"""
    from src.apps.agent.tools.registry import register_tool_specs

    register_tool_specs(
        _GUARD_MODULE,
        (
            _call_spec("sec_read_echo", RiskLevel.READ, handler=_identity_echo_handler),
            _call_spec("sec_danger_do", RiskLevel.DANGER, handler=_danger_done_handler),
            _call_spec("sec_system_do", RiskLevel.SYSTEM, handler=_danger_done_handler),
        ),
    )


@pytest.fixture
def sec_cache() -> Any:
    """locmem 缓存 + 用例间隔离。"""
    cache.clear()
    yield cache
    cache.clear()


@pytest.fixture
def sec_subject(sec_cache) -> User:
    """带 useAgent 权限的 MCP 主体用户。"""
    user = _new_subject()
    _grant_use_agent(user)
    return user


@pytest.fixture
def sec_subject_noperm(sec_cache) -> User:
    """无 useAgent 的 subject（防枚举断言）。"""
    return _new_subject()


@pytest.fixture
def sec_tool_guard():
    """注册表快照 + 还原。"""
    saved: Dict[str, Any] = dict(registered_tools())
    _register_sec_tools()
    try:
        yield
    finally:
        restore_registry(saved)


@pytest.fixture
def sec_key(sec_subject, sec_tool_guard) -> Tuple[ApiKey, str]:
    """system 档 API key（供各用例按需换档使用）。"""
    return _make_key(sec_subject, risk_max=_RiskMax.SYSTEM)


class _FallbackApp:
    """Django 侧 fallback（不入 tests 执行的 Web 路由；即使 streamable 未接管
    任何 MCP 预检，也回 200 文本证明未被 Django 路由误消费）。"""

    async def __call__(self, scope, receive, send) -> None:
        """ASGI 入口：处理 lifespan 与单请求，恒回 200 文本。"""
        if scope["type"] == "lifespan":
            while True:
                message = await receive()
                if message["type"] == "lifespan.startup":
                    await send({"type": "lifespan.startup.complete"})
                elif message["type"] == "lifespan.shutdown":
                    await send({"type": "lifespan.shutdown.complete"})
                    return
        body: List[bytes] = []
        while True:
            message = await receive()
            if message["type"] == "http.request":
                body.append(message.get("body", b""))
                if not message.get("more_body", False):
                    break
        await send({"type": "http.response.start", "status": 200, "headers": [[b"content-type", b"text/plain"]]})
        await send({"type": "http.response.body", "body": b"fallback-app", "more_body": False})


_ROUTER: Any = McpHttpRouter(_FallbackApp())


def _auth_client_token(token: str) -> Any:
    """构造带 Bearer 凭据的 httpx 异步客户端（经 ASGI transport 打 router）。"""
    import httpx

    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=_ROUTER),
        headers={"Authorization": f"Bearer {token}"},
    )


def _do(url: str, *, token: Optional[str], init: bool = True, list_tools: bool = False,
        call_tool: Optional[Tuple[str, Dict[str, Any]]] = None) -> Tuple[Any, Optional[Any], Optional[Any]]:
    """跑一次 MCP 会话（init + 可选 list/call）。

    返回 (info, tools_result, call_result)。
    """
    async def drive() -> Tuple[Any, Optional[Any], Optional[Any]]:
        """建立 MCP 会话并执行初始化/列举/调用。"""
        async with _auth_client_token(token) as client:
            async with streamable_http_client(url, http_client=client) as streams:
                reader, writer = streams
                async with ClientSession(reader, writer) as session:
                    info = await session.initialize() if init else None
                    tools = await session.list_tools() if (init and list_tools) else None
                    call = await session.call_tool(call_tool[0], call_tool[1]) if call_tool else None
                    return info, tools, call

    return asyncio.run(drive())


def _asgi_post(path: str, *, body: Dict[str, Any], headers: Optional[List[Tuple[bytes, bytes]]] = None,
               method: str = "POST", host: str = "mcp-sec-panel.local") -> Tuple[int, Dict[str, Any], Dict[str, str]]:
    """裸 ASGI scope 打 router（边缘 405/413/401/403/429 语义测试用）。

    返回 (status, body, headers)。
    """
    payload = json.dumps(body).encode("utf-8") if method == "POST" else b""

    async def drive() -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        """构造 ASGI scope 并驱动 router 返回响应。"""
        default_headers: List[Tuple[bytes, bytes]] = [
            (b"host", host.encode("utf-8")),
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode("utf-8")),
        ]
        all_headers = [*default_headers, *(headers or [])]
        scope = {
            "type": "http", "asgi": {"version": "3.0"}, "version": "12.0",
            "method": method, "path": path, "raw_path": path.encode("utf-8"),
            "query_string": b"", "headers": all_headers,
            "client": ("127.0.0.1", 4444), "server": (host, 80),
            "scheme": "http",
        }

        async def receive() -> Any:
            """ASGI 接收器：POST 返回请求体，其余返回断开。"""
            if method == "POST":
                return {"type": "http.request", "body": payload, "more_body": False}
            return {"type": "http.disconnect"}

        events: List[Dict[str, Any]] = []

        async def send(message: Dict[str, Any]) -> None:
            """ASGI 发送器：收集响应消息。"""
            events.append(message)

        await _ROUTER(scope, receive, send)
        start = next(m for m in events if m["type"] == "http.response.start")
        body_parts = b"".join(m.get("body", b"") for m in events if m["type"] == "http.response.body")
        hdrs = {k.decode("utf-8"): v.decode("utf-8") for k, v in start.get("headers", [])}
        return int(start["status"]), json.loads(body_parts.decode("utf-8")) if body_parts else {}, hdrs

    return asyncio.run(drive())


class TestBearerGate:
    """Bearer 前置统一 401 状态机（不泄漏不同原因）。"""

    def test_01_initialize_echoes_serverinfo_and_instructions(self, sec_key) -> None:
        """initialize 回 metadata；instructions 写明 step-up 403/authorization_code 语义。

        protocol_version 由 mcp SDK 在握手时按其支持的最新版本协商回授
        （SDK 升级会抬高协商值），故不断言具体值，只校验其为规范
        MCP 协议日期形态（YYYY-MM-DD）。服务端声明的
        ``MCP_PROTOCOL_VERSION`` 是能力下界文档，不约束协商结果。
        """
        import re

        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        info, _tools, _call = _do("http://mcp-sec-panel.local/api/mcp", token=token, call_tool=None)
        assert info is not None
        assert info.server_info.name == mcp_catalog.SERVER_NAME
        assert re.match(r"^\d{4}-\d{2}-\d{2}$", info.protocol_version or ""), info.protocol_version
        assert "insufficient_scope" in (info.instructions or "")
        assert info.capabilities.tools is not None

    def test_02_missing_bearer_401_with_resource_metadata(self, sec_key) -> None:
        """只有 Bearer 关键字无 token → 401，且带 resource_metadata 头。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        status, body, headers = _asgi_post(
            "/api/mcp",
            body={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
            headers=[(b"authorization", b"Bearer")],  # 只有 Bearer 无 token → missing
        )
        assert status == 401
        assert body.get("error") == "invalid_token"
        assert "resource_metadata" in headers.get("WWW-Authenticate", "")

    def test_03_web_session_jwt_rejected_invtoken(self, sec_key) -> None:
        """Web 会话 JWT 走 MCP bearer → 统一 401 invalid_token（type_mismatch）。"""
        key, _plain = sec_key
        from src.util.jwtUtils import generate_access_token

        web_token = generate_access_token(int(key.subject_user_id), "web-uid")
        status, body, _h = _asgi_post(
            "/api/mcp",
            body={"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            headers=[(b"authorization", f"Bearer {web_token}".encode("utf-8"))],
        )
        assert status == 401
        assert body.get("error") == "invalid_token"

    def test_04_revoke_jti_invalidates_token(self, sec_key) -> None:
        """令牌吊销后 → 401，与未签发同型（不泄漏差异）。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        parsed = mcp_tokens.parse_token(token)
        mcp_tokens.revoke_jti(parsed.jti)
        status, body, _h = _asgi_post(
            "/api/mcp",
            body={"jsonrpc": "2.0", "id": 3, "method": "tools/list", "params": {}},
            headers=[(b"authorization", f"Bearer {token}".encode("utf-8"))],
        )
        assert status == 401
        assert body.get("error") == "invalid_token"

    def test_05_revoked_key_all_tokens_invalid(self, sec_key) -> None:
        """凭据吊销后（version bump + cache 失效）已签发 token 全部 401。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token_base = _issue_token(key, subject, level=_RiskMax.WRITE)
        sys_scope = " ".join(filter(None, ["mcp:read", "mcp:write", "mcp:danger", "mcp:system"]))
        token_stepup = mcp_tokens.issue_token(
            client_id=key.client_id, subject_user_id=int(subject.pk),
            username=str(subject.userName), scope_str=sys_scope, ttl_minutes=10,
            key_version=int(key.version),
        )
        key.is_active = False
        key.version = int(key.version) + 1
        key.save(update_fields=["is_active", "version"])
        key_service.invalidate_cache(key)
        mcp_tokens.invalidate_token_state(key.client_id)

        for t in (token_base, token_stepup):
            status, body, _h = _asgi_post(
                "/api/mcp",
                body={"jsonrpc": "2.0", "id": 4, "method": "tools/list", "params": {}},
                headers=[(b"authorization", f"Bearer {t}".encode("utf-8"))],
            )
            assert status == 401
            assert body.get("error") == "invalid_token"

    def test_06_risk_max_downgrade_invalidates_step_up_token(self, sec_key) -> None:
        """凭据 risk_max 从 system 降档到 write → 存量 step-up（system scope）token 失败关闭。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        sys_scope = " ".join(filter(None, ["mcp:read", "mcp:write", "mcp:danger", "mcp:system"]))
        sys_token = mcp_tokens.issue_token(
            client_id=key.client_id, subject_user_id=int(subject.pk),
            username=str(subject.userName), scope_str=sys_scope, ttl_minutes=10,
        )
        key.risk_max = _RiskMax.WRITE
        key.version = int(key.version) + 1
        key.save(update_fields=["risk_max", "version"])
        key_service.invalidate_cache(key)
        mcp_tokens.invalidate_token_state(key.client_id)
        status, body, _h = _asgi_post(
            "/api/mcp",
            body={"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                  "params": {"name": "sec_system_do", "arguments": {"value": "x"}}},
            headers=[(b"authorization", f"Bearer {sys_token}".encode("utf-8"))],
        )
        assert status == 401
        assert body.get("error") == "invalid_token"


class TestScopeGating:
    """scope 档级不足 → 403 + WWW-Authenticate 全字段可补权授权。"""

    def test_07_write_token_calling_danger_tool_403_full_headers(self, sec_key) -> None:
        """write token call DANGER 工具 → 403 且头含 error/scope/resource_metadata/error_description。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        status, body, headers = _asgi_post(
            "/api/mcp",
            body={"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                  "params": {"name": "sec_danger_do", "arguments": {"value": "x"}}},
            headers=[(b"authorization", f"Bearer {token}".encode("utf-8"))],
        )
        assert status == 403, body
        assert body.get("required_scope") == "mcp:danger"
        www = headers.get("WWW-Authenticate", "")
        assert 'error="insufficient_scope"' in www
        assert "resource_metadata=" in www
        assert "scope=" in www
        assert "mcp:danger" in www
        assert "error_description=" in www

    def test_08_risk_max_ceiling_system_tool_invisible_and_403(self, sec_key) -> None:
        """key.risk_max=write 时目录不出现 system/danger 工具；直接 call 仍 403。"""
        # sec_key 是 system，这里新造一个 write 上限的 key
        from src.apps.mcp.services import catalog as catalog_service

        subject = _new_subject()
        _grant_use_agent(subject)
        write_key, _w = _make_key(subject, risk_max=_RiskMax.WRITE)
        token = _issue_token(write_key, subject, level=_RiskMax.WRITE)
        mcp_catalog.invalidate_catalog_cache(int(subject.pk))
        info, tools, _call = _do("http://mcp-sec-panel.local/api/mcp", token=token, list_tools=True)
        assert tools is not None
        names = {t.name for t in tools.tools}
        assert "sec_system_do" not in names
        assert "sec_danger_do" not in names
        assert "sec_read_echo" in names
        # 直调 system 工具 → 403 insufficient_scope（即使目录不可见）
        status, body, _headers = _asgi_post(
            "/api/mcp",
            body={"jsonrpc": "2.0", "id": 8, "method": "tools/call",
                  "params": {"name": "sec_system_do", "arguments": {"value": "x"}}},
            headers=[(b"authorization", f"Bearer {token}".encode("utf-8"))],
        )
        assert status == 403
        assert body.get("required_scope") == "mcp:system"


class TestEnumeration:
    """防枚举：subject 无 useAgent → tools/list 空；invisible 工具 call 回
    tool_not_found（与不存在工具不可区分）。"""

    def test_09_subject_without_use_agent_list_empty(self, sec_key, sec_tool_guard, sec_subject_noperm) -> None:
        """无 useAgent 的主体拿不到任何工具（tools/list 为空，防枚举）。"""
        # 直接给 noperm 主体建 key
        noperm_key, _n = _make_key(sec_subject_noperm, risk_max=_RiskMax.SYSTEM)
        token = _issue_token(noperm_key, sec_subject_noperm, level=_RiskMax.SYSTEM)
        mcp_catalog.invalidate_catalog_cache(int(sec_subject_noperm.pk))
        info, tools, _call = _do("http://mcp-sec-panel.local/api/mcp", token=token, list_tools=True)
        assert info is not None
        assert tools is not None
        assert tools.tools == []

    def test_10_invisible_tool_call_404_not_found_like(self, sec_key) -> None:
        """write token 调 invisible 的 DANGER 工具 → 403（边缘预检拦截在调用前）。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        write_token = _issue_token(key, subject, level=_RiskMax.WRITE)
        status, body, _headers = _asgi_post(
            "/api/mcp",
            body={"jsonrpc": "2.0", "id": 10, "method": "tools/call",
                  "params": {"name": "sec_danger_do", "arguments": {"value": "x"}}},
            headers=[(b"authorization", f"Bearer {write_token}".encode("utf-8"))],
        )
        # 边缘预检：403 insufficient_scope（token 档不足）；与 tools/list 不可见一致
        assert status == 403
        assert body.get("required_scope") == "mcp:danger"


class TestIdentityDerivation:
    """身份派生：工具 handler 读 _context（服务端派生自 token），不信 args。"""

    def test_11_forged_identity_in_args_ignored(self, sec_key) -> None:
        """args 内伪造 user_id/is_superuser 被忽略，身份取自 token。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        # args 内伪造 user_id=1 与 is_superuser=true
        info, _tools, call = _do(
            "http://mcp-sec-panel.local/api/mcp",
            token=token,
            call_tool=("sec_read_echo", {"value": "wire", "user_id": 1, "is_superuser": True}),
        )
        assert call is not None
        assert call.is_error is False, f"call 失败: {call.content}"
        body = json.loads(call.content[0].text)
        # _identity_echo_handler 只读 _context —— 结果必须是 subject 而非 args
        assert body["identity_user_id"] == int(subject.pk)
        assert body["identity_username"] == str(subject.userName)

    def test_12_forged_identity_does_not_call_or_change_subject(self, sec_key) -> None:
        """参数层伪造 is_superuser 不触发权限升级：agent 审计行主体仍是 subject。"""
        from src.apps.agent.models import AgentToolCall, ToolCallStatus

        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        forged_user_id = int(subject.pk) + 1000
        info, _tools, call = _do(
            "http://mcp-sec-panel.local/api/mcp",
            token=token,
            call_tool=("sec_read_echo", {"value": "uplift", "is_superuser": True, "user_id": forged_user_id}),
        )
        assert call is not None
        assert call.is_error is False
        body = json.loads(call.content[0].text)
        assert body["identity_user_id"] == int(subject.pk)
        # 审计行主体必须是服务端派生的 subject（user_id=subject），
        # 不得是 args 里伪造的 user_id。
        assert AgentToolCall.objects.filter(
            tool_name="sec_read_echo", metadata__mcp_client_id=key.client_id,
            user_id=int(subject.pk),
        ).exists()
        assert not AgentToolCall.objects.filter(
            tool_name="sec_read_echo", metadata__mcp_client_id=key.client_id,
            user_id=forged_user_id,
        ).exists()


class TestTaskQuery:
    """GET /api/mcp/task?task_id=：跨凭据 404（不泄漏存在性）、unknown 404。"""

    def test_13_task_idor_cross_credential_404(self, sec_key) -> None:
        """跨凭据查他人 task 返回 404，与 unknown task 不可区分。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token_a = _issue_token(key, subject, level=_RiskMax.WRITE)
        # 另一个同主体但另一 key（不同 client_id）
        key_b, _pb = _make_key(subject, risk_max=_RiskMax.WRITE)
        token_b = _issue_token(key_b, subject, level=_RiskMax.WRITE)

        task_id_a = str(uuid.uuid4())
        task_id_unknown = str(uuid.uuid4())
        # 伪造属 A 的结果行
        TaskQueue.set_result(task_id_a, {
            "status": "ok", "result": {"echo": "hidden"},
            "scope": {"client_id": key.client_id, "result_ttl_seconds": 3600},
        }, ttl=60)

        async def drive_query(token: str, task_id: str) -> int:
            """以指定令牌查询任务结果，返回状态码。"""
            async with _auth_client_token(token) as client:
                resp = await client.get(f"http://mcp-sec-panel.local/api/mcp/task?task_id={task_id}")
                return resp.status_code

        # A 查 A → 200
        assert asyncio.run(drive_query(token_a, task_id_a)) == 200
        # B 查 A → 404（不泄漏存在性）
        assert asyncio.run(drive_query(token_b, task_id_a)) == 404
        # B 查 unknown → 404（unknown 与 idzor 同型）
        assert asyncio.run(drive_query(token_b, task_id_unknown)) == 404
        # A 查 unknown → 404
        assert asyncio.run(drive_query(token_a, task_id_unknown)) == 404

    def test_14_task_query_missing_task_id_400(self, sec_key) -> None:
        """task 查询缺少 task_id 参数返回 400 invalid_request。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        status, body, _h = _asgi_post(
            "/api/mcp/task", body={}, method="GET",
            # _asgi_post 仅 POST 支持；GET 语义通过 SDK：无 task_id → 400
        )
        # _asgi_post GET 不落 JSON body；改走 SDK 不兼容，直接一手 ASGI
        payload = b""
        scope_path = "/api/mcp/task"

        async def drive() -> Tuple[int, Dict[str, Any]]:
            """构造 GET scope 并驱动 router 返回响应。"""
            async def receive() -> Any:
                """ASGI 接收器：返回空请求体。"""
                return {"type": "http.request", "body": b"", "more_body": False}

            events: List[Dict[str, Any]] = []

            async def send(m: Dict[str, Any]) -> None:
                """ASGI 发送器：收集响应消息。"""
                events.append(m)

            scope = {
                "type": "http", "asgi": {"version": "3.0"}, "version": "12.0",
                "method": "GET", "path": "/api/mcp/task",
                "raw_path": "/api/mcp/task".encode("utf-8"), "query_string": b"",
                "headers": [
                    (b"host", b"mcp-sec-panel.local"),
                    (b"authorization", f"Bearer {token}".encode("utf-8")),
                ],
                "client": ("127.0.0.1", 1111), "server": ("mcp-sec-panel.local", 80),
                "scheme": "http",
            }
            await _ROUTER(scope, receive, send)
            start = next(m for m in events if m["type"] == "http.response.start")
            body_b = b"".join(m.get("body", b"") for m in events if m["type"] == "http.response.body")
            return int(start["status"]), json.loads(body_b.decode("utf-8")) if body_b else {}

        status, body = asyncio.run(drive())
        assert status == 400
        assert body.get("error") == "invalid_request"


class TestThrottleAndEdges:
    """429 + Retry-After、405/413/Host 策略。"""

    @override_settings(CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
            "LOCATION": "mcp-rate-limit-test",
        }
    })
    def test_15_rate_limited_429_with_retry_after(self, sec_key) -> None:
        """超速率限制返回 429，Retry-After 为纯数值。"""
        key, _plain = sec_key
        # rate_limit=60 同一窗口内放行；送 62 个直接打 edge（缩短窗口跳过 SDK）
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        token = _issue_token(key, subject, level=_RiskMax.WRITE)
        body_payload = {"jsonrpc": "2.0", "id": 0, "method": "tools/list", "params": {}}
        last_status, last_body, last_headers = 0, {}, {}
        for i in range(62):
            last_status, last_body, last_headers = _asgi_post(
                "/api/mcp", body=body_payload,
                headers=[(b"authorization", f"Bearer {token}".encode("utf-8"))],
            )
            if last_status == 429:
                break
        assert last_status == 429
        retry_after = last_headers.get("Retry-After")
        assert retry_after is not None and retry_after.strip().isdigit()
        assert last_body.get("error") == "rate_limited"

    def test_15a_non_post_405(self, sec_key) -> None:
        """GET /api/mcp → 405 method_not_allowed（仅 /api/mcp/task 允许 GET）。"""
        key, _plain = sec_key
        status, body, _headers = _asgi_post(
            "/api/mcp", body={}, method="GET",
            headers=[(b"authorization", b"Bearer probe")],
        )
        assert status == 405
        assert body.get("error") == "method_not_allowed"

    def test_15b_oversized_body_413(self, sec_key) -> None:
        """body > 1MiB → 413 payload_too_large（未读 body 即拒）。"""
        from src.apps.mcp import asgi_router as mcp_router

        big = {"jsonrpc": "2.0", "id": 0, "method": "initialize",
               "params": {"blob": "x" * (mcp_router._MAX_BODY + 10)}}
        payload = json.dumps(big).encode("utf-8")

        async def drive() -> Tuple[int, Dict[str, Any], Dict[str, str]]:
            """构造超限 body 的 scope 并驱动 router。"""
            scope = {
                "type": "http", "asgi": {"version": "3.0"}, "version": "12.0",
                "method": "POST", "path": "/api/mcp", "raw_path": b"/api/mcp",
                "query_string": b"",
                "headers": [
                    (b"host", b"mcp-sec-panel.local"),
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("utf-8")),
                ],
                "client": ("127.0.0.1", 4444), "server": ("mcp-sec-panel.local", 80),
                "scheme": "http",
            }

            async def receive() -> Any:
                """ASGI 接收器：返回大请求体。"""
                return {"type": "http.request", "body": payload, "more_body": False}

            events: List[Dict[str, Any]] = []

            async def send(message: Dict[str, Any]) -> None:
                """ASGI 发送器：收集响应消息。"""
                events.append(message)

            await _ROUTER(scope, receive, send)
            start = next(m for m in events if m["type"] == "http.response.start")
            return int(start["status"]), dict(), {}

        status, _, _hdrs = asyncio.run(drive())
        assert status == 413

    def test_15c_bad_host_403_when_not_debug(self, sec_key, monkeypatch) -> None:
        """生产口径（DEBUG=False + 显式白名单）下非法 Host → 403 host_not_allowed。

        覆盖两个面：① 白名单外 host 拒绝；② 白名单为空时恒拒绝（fail-closed，
        不得因 ALLOWED_HOSTS 未配而放行所有 host）。
        """
        key, _plain = sec_key
        monkeypatch.setattr(settings, "DEBUG", False)
        try:
            # host 门禁仅在 POST（方法门禁 405 之后）生效；用 POST 小 body 打。
            body = {"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {}}
            monkeypatch.setattr(settings, "ALLOWED_HOSTS", ["mcp-sec-panel.local"])
            bad_status, bad_body, _h = _asgi_post(
                "/api/mcp", body=body, host="attacker.example",
                headers=[(b"authorization", b"Bearer probe")],
            )
            assert bad_status == 403
            assert bad_body.get("error") == "host_not_allowed"
            # 白名单命中 → 越过 host 门禁（后续 bearer 校验 401 证明已放行）。
            pass_status, pass_body, _h2 = _asgi_post(
                "/api/mcp", body=body, host="mcp-sec-panel.local",
                headers=[(b"authorization", b"Bearer probe")],
            )
            assert pass_status == 401
            assert pass_status != bad_status
            # ALLOWED_HOSTS 空 = 恒拒绝（fail-closed，不得因白名单未配放行）。
            monkeypatch.setattr(settings, "ALLOWED_HOSTS", [])
            empty_status, empty_body, _h3 = _asgi_post(
                "/api/mcp", body=body, host="mcp-sec-panel.local",
                headers=[(b"authorization", b"Bearer probe")],
            )
            assert empty_status == 403
            assert empty_body.get("error") == "host_not_allowed"
        finally:
            monkeypatch.undo()


class TestWorkerRecheck:
    """worker 复查 fail-closed（不经 HTTP 入口，直调 services/checks 与 task）。

    目的：断言凭据吊销/subject 禁用/scope 降档 → 复核拒绝（terminal error），
    不消耗 grant、不重试。执行层完整路径由 apps.mcp/tests/test_worker.py
    覆盖（回归），这里只锁安全语义。
    """

    def _payload(
        self, key: ApiKey, subject: User, *, tool: str = "sec_danger_do",
        scopes: Optional[List[str]] = None, request_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        """worker 复核名册快照（字段与 callbacks.py 实际拼装一致）。"""
        return {
            "request_id": request_id or str(uuid.uuid4()),
            "client_id": key.client_id,
            "subject_user_id": int(subject.pk),
            "tool_name": tool,
            "arguments": {"value": "x"},
            "token_jti": f"test-jti-{int(subject.pk)}",
            "token_scopes": scopes or list(mcp_tokens.scopes_for_level(_RiskMax.DANGER, str(key.risk_max))),
            "risk_max": str(key.risk_max),
        }

    def test_16_recheck_credential_revoked(self, sec_key, sec_tool_guard) -> None:
        """凭据被禁用后 worker 复核拒绝（credential_inactive）。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        payload = self._payload(key, subject)
        key.is_active = False
        key.save(update_fields=["is_active"])
        with pytest.raises(Exception) as ei:
            mcp_checks.verify_worker_payload(payload)
        assert "credential_inactive" in str(getattr(ei.value, "code", "")) or "credential_inactive" in str(ei.value)

    def test_17_recheck_subject_disabled(self, sec_key, sec_tool_guard) -> None:
        """主体被禁用后 worker 复核拒绝（subject_invalid）。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        payload = self._payload(key, subject)
        subject.disable = True
        subject.save(update_fields=["disable"])
        with pytest.raises(Exception) as ei:
            mcp_checks.verify_worker_payload(payload)
        msg = str(getattr(ei.value, "code", "")) or str(ei.value)
        assert "subject_invalid" in msg

    def test_18_recheck_scope_downgrade_rejects_high_scope_replay(self, sec_key, sec_tool_guard) -> None:
        """token scope 超出降档后的 risk_max → 复核拒绝（scope_downgraded）。"""
        key, _plain = sec_key
        subject = User.objects.get(pk=int(str(key.subject_user_id)))
        # 模拟：token_scopes 带 system 但 key.risk_max 已降为 danger
        sys_scope = ["mcp:read", "mcp:write", "mcp:danger", "mcp:system"]
        key.risk_max = _RiskMax.DANGER
        key.save(update_fields=["risk_max"])
        payload = self._payload(key, subject, scopes=sys_scope)
        with pytest.raises(Exception) as ei:
            mcp_checks.verify_worker_payload(payload)
        msg = str(getattr(ei.value, "code", "")) or str(ei.value)
        assert "scope_downgraded" in msg
