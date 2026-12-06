"""个人扩展与全局扩展的真实 API、目录和执行边界。"""
from __future__ import annotations

from uuid import uuid4
from unittest.mock import patch

import pytest
from rest_framework.test import APIClient

from src.apps.agent.agents import AgentProfile, _permission_denial
from src.apps.agent.models import AgentMcpServer, AgentSkill
from src.apps.agent.services import extensions
from src.apps.agent.services.tool_catalog import available_tools
from src.apps.agent.tools import mcp_bridge
from src.apps.agent.tools.base import ToolContext
from src.apps.agent.tools.registry import find_tool, replace_tool_namespace
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin
from src.util.jwtUtils import generate_access_token


@pytest.fixture
def actors(db) -> dict[str, User]:
    """三个获授权身份和一个无 Agent 权限身份。"""
    users: dict[str, User] = {}
    for name in ("root", "owner", "other", "denied"):
        user = User.objects.create(userName="extension-" + name, password="x", passwordSalt=name)
        if name == "root":
            make_user_super_admin(user)
        if name in {"owner", "other"}:
            grant_user_codes(user, "useAgent", group_key="extension-" + name, group_name=name)
        invalidate_user_permissions(user.pk)
        users[name] = user
    yield users
    replace_tool_namespace("mcp", {})


def client(user: User) -> APIClient:
    """通过 JWT 和真实路由进入服务。"""
    result = APIClient()
    result.credentials(HTTP_AUTHORIZATION="Bearer " + generate_access_token(user.pk, user.userName))
    return result


def body(kind: str, *, scope: str = "user", key: str = "same-name") -> dict[str, object]:
    """构造不包含客户端身份的完整请求。"""
    common = {"scope": scope, "display_name": "范围测试", "idempotency_key": str(uuid4())}
    if kind == "skill":
        return {**common, "skill_key": key, "prompt_template": "仅按证据完成任务。", "allowed_tools": []}
    return {**common, "server_key": key, "transport_type": "http", "endpoint_url": "https://mcp.example.invalid/mcp", "metadata": {"tools": [{"name": "query", "input_schema": {"type": "object"}}]}}


def endpoint(kind: str) -> str:
    """取得扩展的管理入口。"""
    return "/api/agent/skills/manage" if kind == "skill" else "/api/agent/mcp/servers"


@pytest.mark.parametrize("kind", ["skill", "mcp"])
def test_personal_crud_idempotency_and_cross_user_isolation(actors: dict[str, User], kind: str) -> None:
    """个人同名不冲突，跨用户含超管拒绝详情和修改。"""
    path = endpoint(kind)
    owner = client(actors["owner"])
    request = body(kind)
    first = owner.post(path, request, format="json")
    assert first.status_code == 200, first.content
    record = first.json()["data"]
    replay = owner.post(path, request, format="json")
    assert replay.json()["data"]["id"] == record["id"]
    assert owner.post(path, {**request, "display_name": "changed"}, format="json").status_code == 409
    other = client(actors["other"]).post(path, body(kind), format="json")
    assert other.status_code == 200 and other.json()["data"]["id"] != record["id"]
    global_row = client(actors["root"]).post(path, body(kind, scope="global"), format="json")
    assert global_row.status_code == 200, global_row.content
    listing = owner.get(path, {"scope": "user"})
    assert [item["id"] for item in listing.json()["data"]["list"]] == [record["id"]]
    assert owner.get(path, {"scope": "global"}).status_code == 403
    assert owner.get(path, {"owner_id": actors["other"].pk}).status_code == 400
    detail = path + "/" + record["id"]
    for identity in ("root", "other"):
        other_client = client(actors[identity])
        assert other_client.get(detail).status_code == 404
        assert other_client.put(detail, {"display_name": "evil", "expected_version": 1}, format="json").status_code == 404
        assert other_client.delete(detail, {"expected_version": 1}, format="json").status_code == 404
    update = owner.put(detail, {"display_name": "new", "expected_version": 1}, format="json")
    assert update.status_code == 200 and update.json()["data"]["version"] == 2
    assert owner.put(detail, {"display_name": "stale", "expected_version": 1}, format="json").status_code == 409
    assert owner.put(detail, {"scope": "global", "expected_version": 2}, format="json").status_code == 400
    assert owner.delete(detail, {"expected_version": 2}, format="json").status_code == 200
    assert owner.get(detail).status_code == 404
    assert owner.post(path, request, format="json").status_code == 409
    replacement = owner.post(path, body(kind), format="json")
    assert replacement.status_code == 200 and replacement.json()["data"]["id"] != record["id"]


@pytest.mark.parametrize("kind", ["skill", "mcp"])
def test_global_write_and_actor_fields_are_rejected(actors: dict[str, User], kind: str) -> None:
    """个人写入口不承认客户端 owner，拒绝越权全局与无权限用户。"""
    path = endpoint(kind)
    assert client(actors["owner"]).post(path, body(kind, scope="global"), format="json").status_code == 403
    assert client(actors["owner"]).post(path, {**body(kind), "owner_id": actors["other"].pk}, format="json").status_code == 400
    assert client(actors["denied"]).post(path, body(kind), format="json").status_code == 403
    assert not AgentSkill.objects.exists() and not AgentMcpServer.objects.exists()


def test_personal_mcp_catalog_and_handler_do_not_leak_between_users(actors: dict[str, User], monkeypatch) -> None:
    """同名连接拥有不同模型函数名，私有 handler 也拒绝其他超管。"""
    records = [extensions.create_extension(actors[name], "mcp", body("mcp")) for name in ("owner", "other")]
    mcp_bridge.sync_mcp_tools()
    names = [mcp_bridge.tool_name(record.server_key, "query", owner_user_id=record.owner_id) for record in records]
    assert names[0] != names[1]
    allowed = {spec.name for spec in available_tools(actors["owner"], "full_access")}
    assert names[0] in allowed and names[1] not in allowed
    assert names[0] not in {spec.name for spec in available_tools(actors["root"], "full_access")}
    spec = find_tool(names[0]).spec
    assert _permission_denial(spec, AgentProfile.of(username="root", user_id=actors["root"].pk, is_superuser=True)) is not None
    calls: list[bool] = []

    def invoke(*args: object) -> str:
        """仅记录已通过归属校验的外部调用。"""
        calls.append(True)
        return "ok"

    monkeypatch.setattr(mcp_bridge, "_call_mcp_tool", invoke)
    with pytest.raises(PermissionError):
        spec.handler({}, ToolContext(user=actors["root"], user_id=actors["root"].pk))
    assert calls == []
    assert spec.handler({}, ToolContext(user=actors["owner"], user_id=actors["owner"].pk))["result"] == "ok"
    assert calls == [True]


def test_create_rolls_back_when_audit_cannot_be_recorded(actors: dict[str, User]) -> None:
    """写入与审计失败不能留下半份个人配置。"""
    with patch.object(extensions, "_audit", side_effect=RuntimeError("synthetic failure")):
        with pytest.raises(RuntimeError):
            extensions.create_extension(actors["owner"], "skill", body("skill"))
    assert not AgentSkill.objects.exists()


def test_skill_cannot_include_unauthorized_tools(actors: dict[str, User]) -> None:
    """个人技能配置不能申请额外系统工具。"""
    response = client(actors["owner"]).post(endpoint("skill"), {**body("skill"), "allowed_tools": ["panel_execute_command"]}, format="json")
    assert response.status_code == 403
    assert not AgentSkill.objects.exists()
