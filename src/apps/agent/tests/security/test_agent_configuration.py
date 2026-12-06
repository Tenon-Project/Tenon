"""系统/用户子智能体和 AGENTS.md 的真实 API 边界。"""
from __future__ import annotations

from unittest.mock import patch
from uuid import uuid4

import pytest

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentSubagentProfile,AgentInstructionDocument
from src.apps.agent.services import configuration
from src.apps.agent.tests.security.test_history_search_api import users,client_for
from src.apps.core.authz.cache import invalidate_user_permissions
from src.apps.permission_manager.models import PermissionGroup
from src.apps.user_manager.models import User
from src.tests.security.fixtures import grant_user_codes, make_user_super_admin, revoke_user_codes


@pytest.fixture
def admin(db)->User:
    """具备真实超级管理员角色的测试账号。"""
    user=User.objects.create(userName="config_admin",password="x",passwordSalt="config-admin")
    make_user_super_admin(user)
    invalidate_user_permissions(user.pk)
    return user


def profile_data(scope:str="user",**changes:object)->dict[str,object]:
    """完整配置载荷，不含用户标识。"""
    return {"scope":scope,"name":"Research","description":"核对配置与实际行为","color":"blue","provider_key":"","model_name":"","thinking_mode":"auto","tool_mode":"custom","allowed_tools":["context_status","read_plan"],"system_prompt":"只核对明确给出的范围并报告证据。","inject_instructions":True,"enabled":True,**changes}


def create(client,data:dict[str,object])->dict[str,object]:
    """通过真实创建端点保存配置。"""
    response=client.post("/api/agent/subagent-profiles",{**data,"client_request_id":str(uuid4())},format="json")
    assert response.status_code==200,response.content
    return response.json()["data"]


def grant_configuration_permission(user: User, code: str) -> None:
    """授予当前测试用户单个配置权限，不影响其他角色。"""
    grant_user_codes(user, code, group_key="configuration-" + str(user.pk), group_name="配置专项权限")
    invalidate_user_permissions(user.pk)


def test_global_configuration_permissions_are_independent(users) -> None:
    """供应商管理权限不隐式授予全局指令或子智能体修改权。"""
    owner = users[0]
    client = client_for(owner)
    grant_configuration_permission(owner, "manageAgent")
    assert client.get("/api/agent/subagent-profiles/options").json()["data"]["can_manage_system"] is False
    assert client.post("/api/agent/subagent-profiles", {**profile_data("system"), "client_request_id": str(uuid4())}, format="json").status_code == 403
    assert client.put("/api/agent/instructions/system", {"content": "DENIED", "expected_version": 0}, format="json").status_code == 403
    grant_configuration_permission(owner, "manageAgentSubagent")
    assert client.get("/api/agent/subagent-profiles/options").json()["data"]["can_manage_system"] is True
    system = create(client, profile_data("system"))
    assert client.get("/api/agent/instructions/system").json()["data"]["can_edit"] is False
    assert client.put("/api/agent/instructions/system", {"content": "DENIED", "expected_version": 0}, format="json").status_code == 403
    grant_configuration_permission(owner, "manageAgentInstructions")
    assert client.put("/api/agent/instructions/system", {"content": "GLOBAL", "expected_version": 0}, format="json").status_code == 200
    revoke_user_codes(owner, "manageAgentSubagent")
    invalidate_user_permissions(owner.pk)
    assert client.put(f"/api/agent/subagent-profiles/{system['id']}", {**profile_data("system"), "enabled": False, "expected_version": 1}, format="json").status_code == 403
    assert client.get("/api/agent/instructions/system").json()["data"]["can_edit"] is True
    assert client_for(users[1]).get("/api/agent/instructions/system").json()["data"]["can_edit"] is False


def test_subagent_model_options_and_save_respect_model_grants(users) -> None:
    """下拉和直接保存都不能选择未授权模型。"""
    from src.apps.agent.tests.security.test_model_authorization import make_provider
    from src.apps.core.llm.models import LLMModelGrant

    owner = users[0]
    make_provider()
    role = PermissionGroup.objects.get(key="history_reader")
    LLMModelGrant.objects.create(role=role, provider_key="grant-provider", model_name="model-a")
    client = client_for(owner)
    options = client.get("/api/agent/subagent-profiles/options").json()["data"]["models"]
    assert [(item["provider_key"], item["model_name"]) for item in options] == [("grant-provider", "model-a")]
    data = profile_data(provider_key="grant-provider", model_name="model-b")
    assert client.post("/api/agent/subagent-profiles", {**data, "client_request_id": str(uuid4())}, format="json").status_code == 403
    assert not AgentSubagentProfile.objects.exists()
    data["model_name"] = "model-a"
    assert client.post("/api/agent/subagent-profiles", {**data, "client_request_id": str(uuid4())}, format="json").status_code == 200


def test_profiles_scope_version_and_replay(users,admin)->None:
    """共享配置与私人配置隔离，同值重试幂等，旧版本不能覆盖新状态。"""
    owner,other,denied=users
    system=create(client_for(admin),profile_data("system"))
    private=create(client_for(owner),profile_data())
    assert system["id"]!=private["id"]
    hits=client_for(other).get("/api/agent/subagent-profiles").json()["data"]["list"]
    assert system["id"] in {item["id"] for item in hits}
    assert private["id"] not in {item["id"] for item in hits}
    url=f"/api/agent/subagent-profiles/{private['id']}"
    assert client_for(other).get(url).status_code==404
    assert client_for(other).put(url,{**profile_data(),"expected_version":1},format="json").status_code==404
    assert client_for(denied).get("/api/agent/subagent-profiles").status_code==403
    assert client_for(owner).put(f"/api/agent/subagent-profiles/{system['id']}",{**profile_data("system"),"expected_version":1},format="json").status_code==403
    updated=client_for(owner).put(url,{**profile_data(description="新的说明"),"expected_version":1},format="json")
    assert updated.status_code==200,updated.content
    assert updated.json()["data"]["version"]==2
    stale=client_for(owner).put(url,{**profile_data(name="Different"),"expected_version":1},format="json")
    assert stale.status_code==409
    assert AgentSubagentProfile.objects.get(pk=private["id"]).name=="Research"
    request={**profile_data(name="Verifier"),"client_request_id":str(uuid4())}
    first=client_for(owner).post("/api/agent/subagent-profiles",request,format="json")
    second=client_for(owner).post("/api/agent/subagent-profiles",request,format="json")
    assert first.json()["data"]["id"]==second.json()["data"]["id"]
    assert client_for(owner).post("/api/agent/subagent-profiles",{**request,"name":"Changed"},format="json").status_code==409


@pytest.mark.parametrize("changes",[{"owner_id":1},{"scope":"other"},{"color":"url(https://example.com)"},{"tool_mode":"shell"},{"allowed_tools":["node_shutdown"]},{"allowed_tools":["context_status","context_status"]},{"provider_key":"missing","model_name":"missing"},{"thinking_mode":"invented"}])
def test_profile_input_rejects_unknown_fields_and_authority(users,changes)->None:
    """配置不能携带身份、未知模型或超出权限的工具。"""
    response=client_for(users[0]).post("/api/agent/subagent-profiles",{**profile_data(),**changes,"client_request_id":str(uuid4())},format="json")
    assert response.status_code==400,response.content
    assert AgentSubagentProfile.objects.count()==0


def test_profile_delete_and_disable_are_enforced(users,admin)->None:
    """停用内置角色和删除私人角色都阻止新的委派。"""
    response=client_for(admin).get("/api/agent/subagent-profiles/builtin:general")
    assert response.status_code==200
    template=response.json()["data"]
    data={key:template[key] for key in configuration.PROFILE_FIELDS}
    response=client_for(admin).put("/api/agent/subagent-profiles/builtin:general",{**data,"enabled":False,"expected_version":0},format="json")
    assert response.status_code==200,response.content
    with pytest.raises(PermissionError): configuration.execution_profile(users[0],"general")
    private=create(client_for(users[0]),profile_data())
    assert client_for(users[1]).delete(f"/api/agent/subagent-profiles/{private['id']}",{"expected_version":1},format="json").status_code==404
    assert client_for(users[0]).delete(f"/api/agent/subagent-profiles/{private['id']}",{"expected_version":1},format="json").status_code==200
    assert AgentSubagentProfile.objects.get(pk=private["id"]).deleted_at is not None
    with pytest.raises(repo.NotFound): configuration.execution_profile(users[0],private["role_key"])
    assert client_for(users[0]).get("/api/agent/subagent-profiles/999999999999999999999999999999").status_code==404


def test_instruction_documents_share_standard_name_and_isolate_users(users,admin)->None:
    """两级文档均为 AGENTS.md，普通用户不能修改系统或其他人的内容。"""
    owner,other,denied=users
    client=client_for(owner)
    assert client.get("/api/agent/instructions/system").json()["data"]["name"]=="AGENTS.md"
    assert client.put("/api/agent/instructions/system",{"content":"spoof","expected_version":0},format="json").status_code==403
    assert client_for(admin).put("/api/agent/instructions/system",{"content":"GLOBAL_RULE","expected_version":0},format="json").status_code==200
    assert client.put("/api/agent/instructions/user",{"content":"OWNER_RULE","expected_version":0},format="json").status_code==200
    assert client_for(other).put("/api/agent/instructions/user",{"content":"OTHER_RULE","expected_version":0},format="json").status_code==200
    own=client.get("/api/agent/instructions/user").json()["data"]
    assert own["name"]=="AGENTS.md" and own["content"]=="OWNER_RULE"
    assert client.put("/api/agent/instructions/user",{"content":"stale","expected_version":0},format="json").status_code==409
    assert client.get("/api/agent/instructions/user",{"owner_id":other.pk}).status_code==400
    assert client_for(denied).get("/api/agent/instructions/system").status_code==403
    context=configuration.instruction_context(owner)
    assert "GLOBAL_RULE" in context and "OWNER_RULE" in context and "OTHER_RULE" not in context
    from src.apps.agent.services.chat import _build_profile
    from src.apps.agent.prompts import render_system_prompt

    session=repo.create_session(owner)
    from src.apps.agent.models import AgentQuestion

    AgentQuestion.objects.create(session=session,request_id="configuration-question",questions=[{"id":"q1","question":"维护窗口？"}],answers={"q1":"OWNER_ANSWER"},status="answered",deferred=True)
    prompt=render_system_prompt(_build_profile(owner,session.pk,1))
    assert "GLOBAL_RULE" in prompt and "OWNER_RULE" in prompt and "OTHER_RULE" not in prompt
    assert "OWNER_ANSWER" in prompt
    assert AgentInstructionDocument.objects.count()==3


def test_configuration_write_rolls_back_and_audit_excludes_private_content(users,django_capture_on_commit_callbacks)->None:
    """失败创建不留记录；成功审计只带对象和作用域摘要。"""
    data={**profile_data(),"client_request_id":str(uuid4())}
    with patch.object(configuration,"_audit",side_effect=RuntimeError("audit enqueue failed")):
        with pytest.raises(RuntimeError): configuration.create_profile(users[0],data)
    assert AgentSubagentProfile.objects.count()==0
    with patch("src.apps.core.audit.publisher.default_audit_publisher.write") as publish:
        with django_capture_on_commit_callbacks(execute=True): configuration.create_profile(users[0],data)
    assert publish.call_count==1
    assert "system_prompt" not in str(publish.call_args)
    assert profile_data()["system_prompt"] not in str(publish.call_args)


def test_lp_agent_configuration_permission_codes_and_catalog(users) -> None:
    """P2-06: LP agent.* 新权限码正确驱动配置接口授权与 ToolCatalog 配置过滤。"""
    from src.apps.core.authz.service import AuthorizationDenied
    from src.apps.agent.services.tool_catalog import configuration_tools

    owner = users[0]
    denied = users[2]
    client = client_for(owner)

    with pytest.raises(AuthorizationDenied):
        configuration_tools(denied)

    grant_configuration_permission(owner, "agent.subagent.manage")
    assert client.get("/api/agent/subagent-profiles/options").json()["data"]["can_manage_system"] is True
    created = create(client, profile_data("system"))
    assert created["scope"] == "system"
    assert client.put("/api/agent/instructions/system", {"content": "DENY", "expected_version": 0}, format="json").status_code == 403

    # 拥有 agent.subagent.manage 时，configuration_tools 允许访问而不抛出 403
    assert isinstance(configuration_tools(owner), tuple)

    grant_configuration_permission(owner, "agent.instructions.manage")
    assert client.put("/api/agent/instructions/system", {"content": "LP_OK", "expected_version": 0}, format="json").status_code == 200
