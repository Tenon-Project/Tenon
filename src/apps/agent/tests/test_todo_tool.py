"""持久化计划工具的版本、输入约束和恢复测试。"""
from __future__ import annotations

import pytest
from asgiref.sync import sync_to_async
from rest_framework.exceptions import ValidationError

from src.apps.agent import repositories as repo
from src.apps.agent.services import planning
from src.apps.agent.tools.base import ToolContext,ToolOutcome
from src.apps.agent.tools.gate import execute_tool
from src.apps.agent.tools.todo import TODO_TOOLS
from src.apps.agent.tests.security.test_history_search_api import users


@pytest.fixture
def session(users):
    """获授权普通用户的真实会话。"""
    return repo.create_session(users[0])


def test_update_read_retry_and_version(users,session)->None:
    """数据库恢复同一份计划，同值重试幂等，旧版本冲突。"""
    data={"plan":[{"step":"检查服务","status":"completed"},{"step":"等待维护窗口","status":"blocked"}],"expected_version":0}
    result=planning.update_plan(users[0],session.pk,data)
    assert result["version"]==1
    assert planning.read_plan(users[0],session.pk)==result
    assert planning.update_plan(users[0],session.pk,data)==result
    with pytest.raises(repo.VersionConflict):
        planning.update_plan(users[0],session.pk,{"plan":[{"step":"其他步骤","status":"pending"}],"expected_version":0})
    assert planning.read_plan(users[0],session.pk)==result
    cleared=planning.update_plan(users[0],session.pk,{"plan":[],"expected_version":1})
    assert cleared["version"]==2
    assert planning.read_plan(users[0],session.pk)["plan"]==[]


@pytest.mark.parametrize("plan",[
    [{"step":"","status":"pending"}],
    [{"step":"A","status":"invented"}],
    [{"step":"A","status":"in_progress"},{"step":"B","status":"in_progress"}],
    [{"step":"A","status":"pending","user_id":2}],
    [None],
])
def test_invalid_plan_never_changes_state(users,session,plan)->None:
    """未知字段、无效步骤和多进行中状态均拒绝。"""
    with pytest.raises(ValidationError):
        planning.update_plan(users[0],session.pk,{"plan":plan,"expected_version":0})
    assert planning.read_plan(users[0],session.pk)["version"]==0


def test_plan_owner_and_capability_are_checked(users,session)->None:
    """其他用户和无权限用户都不能读取或覆盖会话计划。"""
    with pytest.raises(repo.NotFound): planning.read_plan(users[1],session.pk)
    with pytest.raises(PermissionError): planning.read_plan(users[2],session.pk)
    with pytest.raises(repo.NotFound): planning.update_plan(users[1],session.pk,{"plan":[],"expected_version":0})


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_plan_tools_execute_real_storage(users,session)->None:
    """模型工具执行路径真实保存并从新查询恢复。"""
    write=next(item for item in TODO_TOOLS if item.name=="update_plan")
    read=next(item for item in TODO_TOOLS if item.name=="read_plan")
    context=ToolContext(user=users[0],user_id=users[0].pk,session_id=session.pk)
    result=await execute_tool(write,{"plan":[{"step":"回归检查","status":"in_progress"}],"expected_version":0},context)
    assert result.outcome is ToolOutcome.SUCCESS
    restored=await execute_tool(read,{},context)
    assert restored.payload["version"]==1
    assert restored.payload["plan"][0]["step"]=="回归检查"
    await sync_to_async(session.refresh_from_db)()
    assert session.metadata["workflow_plan"]["version"]==1


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_model_invokes_plan_tool_and_persists_result(users,session)->None:
    """确定性模型经完整 Agent 工具门控更新真实会话计划。"""
    from pydantic_ai.models.function import FunctionModel
    from pydantic_ai.messages import ModelResponse,ToolCallPart,ToolReturnPart,TextPart
    from src.apps.agent.agents import AgentProfile,build_agent

    def respond(messages,info):
        """先调用计划工具，再根据真实回执完成回答。"""
        if any(isinstance(part,ToolReturnPart) for message in messages for part in message.parts):
            return ModelResponse(parts=[TextPart("计划已保存")])
        return ModelResponse(parts=[ToolCallPart("update_plan",{"plan":[{"step":"验证实际调用","status":"pending"}],"expected_version":0},tool_call_id="workflow-plan-call")])

    agent,profile=build_agent(FunctionModel(respond),AgentProfile.of(username=users[0].userName,user=users[0],user_id=users[0].pk,session_id=session.pk,mode="plan"),allowed_tool_names=("update_plan",))
    result=await agent.run("保存检查计划",deps=profile)
    assert result.output=="计划已保存"
    saved=await sync_to_async(planning.read_plan)(users[0],session.pk)
    assert saved["plan"]==[{"step":"验证实际调用","status":"pending"}]


def test_parallel_plan_join_and_artifact_recovery(users, session):
    steps = [
        {"id": "a", "step": "调查", "status": "in_progress", "artifacts": ["reports/a.md"]},
        {"id": "b", "step": "检查", "status": "in_progress"},
        {"id": "c", "step": "汇总", "status": "pending", "depends_on": ["a", "b"]},
    ]
    saved = planning.update_plan(users[0], session.pk, {"plan": steps, "expected_version": 0})
    assert planning.read_plan(users[0], session.pk) == saved
    for index, patch in (
        (0, {"id": "b"}), (0, {"artifacts": ["../out"]}), (2, {"depends_on": ["unknown"]}),
        (2, {"status": "in_progress"}), (2, {"depends_on": ["c"]}),
    ):
        invalid = [dict(item) for item in steps]
        invalid[index].update(patch)
        with pytest.raises(ValidationError):
            planning.update_plan(users[0], session.pk, {"plan": invalid, "expected_version": 1})
    assert planning.read_plan(users[0], session.pk) == saved
    for item in steps[:2]:
        item["status"] = "completed"
    steps[2]["status"] = "in_progress"
    assert planning.update_plan(users[0], session.pk, {"plan": steps, "expected_version": 1})["version"] == 2
