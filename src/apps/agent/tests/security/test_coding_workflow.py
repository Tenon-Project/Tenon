"""工作流 API、工具目录、幂等归属与注册边界。"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.agent import repositories as repo
from src.apps.agent.models import SessionState
from src.apps.agent.services.planning import update_plan
from src.apps.agent.tests.security.test_history_search_api import users,client_for
from src.apps.agent.tools import goal_store
from src.apps.agent.tools.base import ToolSpec,RiskLevel
from src.apps.agent.tools.registry import register_tool_specs,registered_tools,restore_registry


def test_workflow_api_scope_and_database_state(users)->None:
    """真实 JWT API 只读取本人计划，缺权限、跨用户及未知参数拒绝。"""
    owner,other,denied=users
    session=repo.create_session(owner)
    update_plan(owner,session.pk,{"plan":[{"step":"校验服务","status":"blocked"}],"expected_version":0})
    goal=goal_store.create_goal(owner,session_id=session.pk,objective="检查工作流",success_criteria="校验结果可恢复")
    url=f"/api/agent/sessions/{session.pk}/workflow"
    response=client_for(owner).get(url)
    assert response.status_code==200,response.content
    data=response.json()["data"]
    assert data["session_id"]==str(session.pk)
    assert data["plan"]["plan"][0]["status"]=="blocked"
    assert data["goals"][0]["goal_id"]==goal.pk
    assert data["tasks"]==[]
    assert data["context"] is None
    assert client_for(other).get(url).status_code==404
    assert client_for(denied).get(url).status_code==403
    assert client_for(owner).get(url,{"user_id":other.pk}).status_code==400
    session.state=SessionState.DELETED;session.save(update_fields=["state"])
    assert client_for(owner).get(url).status_code==404


def test_tool_catalog_exposes_real_workflow_tools_and_filters_permissions(users)->None:
    """目录来自注册工具而非卡片，并遵循权限和计划档位。"""
    owner,other,denied=users
    session=repo.create_session(owner,mode="plan")
    response=client_for(owner).get("/api/agent/tools",{"session_id":session.pk})
    assert response.status_code==200,response.content
    rows=response.json()["data"]["list"]
    names={item["name"] for item in rows}
    assert {"read_plan","update_plan","goal_create","context_status","compact_context"}<=names
    assert not names.intersection({"goal_consume","todo_write","todo_read","command_execute","dev_command_run"})
    assert len(names)==len(rows)
    assert client_for(other).get("/api/agent/tools",{"session_id":session.pk}).status_code==404
    assert client_for(denied).get("/api/agent/tools").status_code==403
    assert client_for(owner).get("/api/agent/tools",{"user_id":other.pk}).status_code==400
    assert client_for(owner).get("/api/agent/tools",{"purpose":"configuration"}).status_code==403


def test_goal_idempotency_is_scoped_and_conflicting_retries_do_not_mutate(users)->None:
    """相同幂等键不能取得另一用户目标，外来会话不能绑定。"""
    owner,other,_=users
    session=repo.create_session(owner)
    another=repo.create_session(other)
    first=goal_store.create_goal(owner,session_id=session.pk,objective="检查节点",success_criteria="状态可恢复",idempotency_key="same-key")
    second=goal_store.create_goal(other,session_id=another.pk,objective="检查节点",success_criteria="状态可恢复",idempotency_key="same-key")
    assert first.pk!=second.pk
    with pytest.raises(ValueError): goal_store.create_goal(other,session_id=session.pk,objective="检查节点",success_criteria="状态可恢复")
    with pytest.raises(ValueError): goal_store.create_goal(owner,session_id=session.pk,objective="不同目标",success_criteria="状态可恢复",idempotency_key="same-key")
    first.refresh_from_db()
    assert first.objective=="检查节点"


def test_registry_rejects_global_duplicates_without_partial_registration()->None:
    """跨模块冲突和批内重名均不留下半批工具。"""
    saved=dict(registered_tools())
    def spec(name:str)->ToolSpec:
        """创建测试工具声明。"""
        return ToolSpec(name=name,description="测试",parameters_schema={"type":"object"},risk_level=RiskLevel.READ)
    try:
        with pytest.raises(ValueError): register_tool_specs("audit-collision",(spec("workflow-new"),spec("node_list")))
        assert dict(registered_tools())==saved
        with pytest.raises(ValueError): register_tool_specs("audit-collision",(spec("workflow-new"),spec("workflow-new")))
        assert dict(registered_tools())==saved
    finally: restore_registry(saved)


def test_catalog_excludes_tools_without_a_live_provider(users)->None:
    """注册残留不能伪装成可调用工具，不删除其持久声明。"""
    saved=dict(registered_tools())
    try:
        register_tool_specs("plugin.inactive",(ToolSpec(name="inactive_provider_probe",description="测试残留",parameters_schema={"type":"object"},risk_level=RiskLevel.READ,plugin_id="missing-provider",handler=lambda args,context:{}),))
        response=client_for(users[0]).get("/api/agent/tools")
        assert response.status_code==200
        assert "inactive_provider_probe" not in {item["name"] for item in response.json()["data"]["list"]}
        assert "plugin.inactive:inactive_provider_probe" in registered_tools()
    finally: restore_registry(saved)
