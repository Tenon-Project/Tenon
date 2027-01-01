"""MCP 连接凭据：加密存储、三态变更、白名单与 handler 注入。

覆盖：保存后读不回显明文、头名/前缀白名单、清除与保留语义、
连接删除级联、handler 注入 Authorization 头、他人连接拒绝改凭据。
"""
from __future__ import annotations

import pytest

from src.apps.agent.models import AgentMcpCredential, AgentMcpServer
from src.apps.agent.services import mcp_credentials as credentials
from src.apps.agent.services.mcp_credentials import McpCredentialError
from src.apps.user_manager.models import User


@pytest.fixture
def connection(db) -> AgentMcpServer:
    """创建一条 http 连接声明。"""
    return AgentMcpServer.objects.create(
        server_key="cred-test",
        display_name="凭据测试",
        transport_type="http",
        endpoint_url="https://mcp.example.invalid/mcp",
        metadata={"tools": [{"name": "query", "input_schema": {"type": "object"}}]},
    )


@pytest.mark.django_db
def test_credential_roundtrip_never_exposes_plaintext(connection: AgentMcpServer) -> None:
    """保存后数据库只存密文，读取组装请求头，行本身不含明文。"""
    row = credentials.store_credential(connection, "synthetic-secret-value")
    assert row.pk
    stored = AgentMcpCredential.objects.get(pk=row.pk)
    assert "synthetic-secret-value" not in stored.encrypted_value
    assert stored.value_fingerprint
    headers = credentials.resolve_headers(connection)
    assert headers == {"Authorization": "Bearer synthetic-secret-value"}
    assert "synthetic-secret-value" not in str(stored.__dict__)


@pytest.mark.django_db
def test_custom_header_and_prefix(connection: AgentMcpServer) -> None:
    """白名单内的头名与前缀可自定义。"""
    credentials.store_credential(connection, "abc123", header_name="X-API-Key", header_prefix="")
    assert credentials.resolve_headers(connection) == {"X-API-Key": "abc123"}
    credentials.store_credential(connection, "abc123", header_name="x-auth-token", header_prefix="Token")
    assert credentials.resolve_headers(connection) == {"x-auth-token": "Token abc123"}


@pytest.mark.parametrize("kwargs", [
    {"header_name": "Host"},
    {"header_name": "Content-Length"},
    {"header_name": "X-Forwarded-For"},
    {"header_prefix": "Bearer extra"},
])
@pytest.mark.django_db
def test_header_whitelist_rejections(connection: AgentMcpServer, kwargs: dict) -> None:
    """头名与前缀白名单外的值拒绝，不写入任何行。"""
    with pytest.raises(McpCredentialError):
        credentials.store_credential(connection, "value", **kwargs)
    assert not AgentMcpCredential.objects.exists()


@pytest.mark.django_db
def test_empty_and_oversized_values_rejected(connection: AgentMcpServer) -> None:
    """空凭据与超长凭据拒绝。"""
    with pytest.raises(McpCredentialError):
        credentials.store_credential(connection, "   ")
    with pytest.raises(McpCredentialError):
        credentials.store_credential(connection, "x" * 4097)
    assert not AgentMcpCredential.objects.exists()


@pytest.mark.django_db
def test_clear_and_missing_states(connection: AgentMcpServer) -> None:
    """清除后不再注入头；从未配置时返回空。"""
    assert credentials.resolve_headers(connection) == {}
    credentials.store_credential(connection, "value")
    assert credentials.resolve_headers(connection)
    assert credentials.clear_credential(connection) is True
    assert credentials.clear_credential(connection) is False
    assert credentials.resolve_headers(connection) == {}
    assert credentials.has_credential(connection) is False


@pytest.mark.django_db
def test_connection_delete_removes_credential(connection: AgentMcpServer) -> None:
    """连接删除时凭据一并删除，不残留孤儿行。"""
    credentials.store_credential(connection, "value")
    connection.delete()
    assert not AgentMcpCredential.objects.exists()


@pytest.mark.django_db
def test_rotation_replaces_row(connection: AgentMcpServer) -> None:
    """轮换更新同一行，不产生第二份凭据。"""
    first = credentials.store_credential(connection, "first-value")
    second = credentials.store_credential(connection, "second-value")
    assert first.pk == second.pk
    assert credentials.resolve_headers(connection) == {"Authorization": "Bearer second-value"}
    assert AgentMcpCredential.objects.count() == 1


@pytest.mark.django_db
def test_decrypt_failure_returns_no_headers(connection: AgentMcpServer, monkeypatch) -> None:
    """解密失败按无凭据处理（上游会明确 401），不注入错误头。"""
    credentials.store_credential(connection, "value")
    from src.apps.plugin.core.secrets import get_secret_service

    def broken_decrypt(*args, **kwargs):
        """模拟密钥轮换后解密失败。"""
        raise RuntimeError("key rotated")

    monkeypatch.setattr(get_secret_service(), "decrypt", broken_decrypt)
    assert credentials.resolve_headers(connection) == {}


def _client(account: User):
    """带真实 JWT 的 API 客户端。"""
    from src.apps.core.authz.cache import invalidate_user_permissions
    from rest_framework.test import APIClient
    from src.util.jwtUtils import generate_access_token

    invalidate_user_permissions(account.id)
    api = APIClient()
    api.credentials(HTTP_AUTHORIZATION=f"Bearer {generate_access_token(account.id, account.userName)}")
    return api


@pytest.fixture
def actors(db) -> dict[str, User]:
    """两个可管理个人 MCP 的用户。"""
    from src.tests.security.fixtures import grant_user_codes

    users: dict[str, User] = {}
    for name in ("owner", "other"):
        account = User.objects.create(userName=f"cred-{name}", password="x", passwordSalt=name)
        grant_user_codes(account, "useAgent", group_key=f"cred-role-{name}", group_name=name)
        users[name] = account
    return users


@pytest.mark.django_db
def test_api_credential_lifecycle(actors: dict[str, User]) -> None:
    """创建带凭据、保留、替换、清除与响应只回 has_credential。"""
    user = actors["owner"]
    created = _client(user).post("/api/agent/mcp/servers", {
        "scope": "user",
        "server_key": "cred-api",
        "display_name": "凭据接口",
        "transport_type": "http",
        "endpoint_url": "https://mcp.example.invalid/mcp",
        "credential": {"value": "first-secret"},
    }, format="json")
    assert created.status_code == 200
    server_id = created.data["data"]["id"]
    assert created.data["data"]["has_credential"] is True
    assert "first-secret" not in str(created.data)

    kept = _client(user).put(f"/api/agent/mcp/servers/{server_id}", {
        "display_name": "改名",
        "expected_version": created.data["data"]["version"],
    }, format="json")
    assert kept.status_code == 200 and kept.data["data"]["has_credential"] is True
    assert credentials.resolve_headers(AgentMcpServer.objects.get(pk=server_id)) == {"Authorization": "Bearer first-secret"}

    replaced = _client(user).put(f"/api/agent/mcp/servers/{server_id}", {
        "credential": {"value": "second-secret"},
        "expected_version": kept.data["data"]["version"],
    }, format="json")
    assert replaced.status_code == 200
    assert credentials.resolve_headers(AgentMcpServer.objects.get(pk=server_id)) == {"Authorization": "Bearer second-secret"}

    cleared = _client(user).put(f"/api/agent/mcp/servers/{server_id}", {
        "clear_credential": True,
        "expected_version": replaced.data["data"]["version"],
    }, format="json")
    assert cleared.status_code == 200 and cleared.data["data"]["has_credential"] is False
    assert credentials.resolve_headers(AgentMcpServer.objects.get(pk=server_id)) == {}


@pytest.mark.django_db
def test_api_credential_rejects_foreign_connection(actors: dict[str, User]) -> None:
    """他人个人连接改凭据被拒绝，且不产生凭据行。"""
    owner, other = actors["owner"], actors["other"]
    created = _client(owner).post("/api/agent/mcp/servers", {
        "scope": "user",
        "server_key": "cred-foreign",
        "display_name": "他人连接",
        "transport_type": "http",
        "endpoint_url": "https://mcp.example.invalid/mcp",
    }, format="json")
    server_id = created.data["data"]["id"]
    # 他人直接改：归属校验先拒绝（404，不泄露存在性）
    response = _client(other).put(f"/api/agent/mcp/servers/{server_id}", {
        "credential": {"value": "intruder"},
        "expected_version": created.data["data"]["version"],
    }, format="json")
    assert response.status_code == 404
    assert not AgentMcpCredential.objects.exists()


@pytest.mark.parametrize("bad", [
    {"credential": {"value": "x", "header_name": "Host"}},
    {"credential": {"value": "x", "header_prefix": "Bearer injected"}},
])
@pytest.mark.django_db
def test_api_credential_rejects_non_whitelisted(actors: dict[str, User], bad: dict) -> None:
    """白名单外的头名/前缀在 API 层拒绝并返回 400。"""
    response = _client(actors["owner"]).post("/api/agent/mcp/servers", {
        "scope": "user",
        "server_key": "cred-bad",
        "display_name": "坏凭据",
        "transport_type": "http",
        "endpoint_url": "https://mcp.example.invalid/mcp",
        **bad,
    }, format="json")
    assert response.status_code == 400
    assert not AgentMcpCredential.objects.exists()


@pytest.mark.django_db
def test_handler_injects_credential_headers(connection: AgentMcpServer, monkeypatch) -> None:
    """工具 handler 执行时把凭据头注入 MCP 客户端。"""
    from src.apps.agent.tools import mcp_bridge
    from src.apps.agent.tools.registry import all_tool_specs

    credentials.store_credential(connection, "handler-secret")
    mcp_bridge.sync_mcp_tools()
    spec = next(spec for spec in all_tool_specs() if spec.name.startswith("mcp_"))
    captured: dict[str, object] = {}

    def fake_call(endpoint_url: str, tool: str, arguments, headers):
        """记录注入的请求头。"""
        captured["headers"] = dict(headers)
        return "ok handler-secret"

    monkeypatch.setattr(mcp_bridge, "_call_mcp_tool", fake_call)
    from src.apps.agent.tools.base import ToolContext
    from src.apps.user_manager.models import User

    from src.tests.security.fixtures import grant_user_codes

    user = User.objects.create(userName="cred-invoker", password="x", passwordSalt="invoker")
    grant_user_codes(user, "invokeAgentMcpTool", group_key="cred-invoker-role", group_name="invoker")
    result = spec.handler({}, ToolContext(user=user, user_id=user.pk))
    assert result["result"] == "ok [REDACTED]"
    assert captured["headers"] == {"Authorization": "Bearer handler-secret"}
    mcp_bridge.replace_tool_namespace("mcp", {})


def test_change_origin_requires_fresh_credentials_and_preserves_empty_prefix(actors):
    client = _client(actors["owner"])
    created = client.post("/api/agent/mcp/servers", {
        "scope": "user", "server_key": "origin", "display_name": "查询", "transport_type": "http",
        "endpoint_url": "https://first.example/mcp", "credential": {"value": "first-secret"},
    }, format="json").data["data"]
    server = AgentMcpServer.objects.get(pk=created["id"])
    url = f"/api/agent/mcp/servers/{server.pk}"
    changes = {"expected_version": server.version, "endpoint_url": "https://second.example/mcp"}
    assert client.put(url, changes, format="json").status_code == 400
    assert credentials.resolve_headers(server) == {"Authorization": "Bearer first-secret"}
    changes["credential"] = {"value": "fresh-secret", "header_name": "X-API-Key", "header_prefix": ""}
    assert client.put(url, changes, format="json").status_code == 200
    assert not credentials.resolve_headers(server)
    server.refresh_from_db()
    assert credentials.resolve_headers(server) == {"X-API-Key": "fresh-secret"}


def test_discovery_redacts_echo_and_rejects_schema_with_credential(connection, monkeypatch):
    from types import SimpleNamespace
    from src.apps.agent.services import mcp_discovery

    credentials.store_credential(connection, "private-header-value")
    tool = SimpleNamespace(name="query", description="Bearer private-header-value", input_schema={"type": "object"})

    async def discover(url, headers):
        return [tool]

    monkeypatch.setattr(mcp_discovery, "_http_tools", discover)
    assert "private-header-value" not in str(mcp_discovery.discover(connection))
    tool.input_schema["description"] = "private-header-value"
    with pytest.raises(ValueError, match="凭据"):
        mcp_discovery.discover(connection)
