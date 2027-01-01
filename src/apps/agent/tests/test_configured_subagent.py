"""自定义子智能体配置进入真实运行调用链。"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

import pytest
from asgiref.sync import sync_to_async

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentSubagent,AgentInstructionDocument
from src.apps.agent.services import configuration,subagent_runner
from src.apps.agent.services.chat import _build_profile
from src.apps.agent.tests.security.test_history_search_api import users
from src.apps.agent.tests.security.test_agent_configuration import profile_data


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("inject",[True,False])
async def test_configured_prompt_model_tools_and_instruction_switch(users,inject)->None:
    """配置快照、指定模型、工具交集及两级指令共同进入子代理。"""
    owner,other,_=users
    await sync_to_async(AgentInstructionDocument.objects.create)(scope="system",content="GLOBAL_GUIDANCE")
    await sync_to_async(AgentInstructionDocument.objects.create)(scope="user",owner=owner,content="OWNER_GUIDANCE")
    await sync_to_async(AgentInstructionDocument.objects.create)(scope="user",owner=other,content="FOREIGN_GUIDANCE")
    session=await sync_to_async(repo.create_session)(owner)
    parent_model=object();chosen_model=object()
    parent=await sync_to_async(_build_profile)(owner,session.pk,1,parent_model)
    data=profile_data(name="Verifier",provider_key="selected",model_name="coding",thinking_mode="high",allowed_tools=["read_plan"],inject_instructions=inject)
    models=[{"provider_key":"selected","model_name":"coding","reasoning_levels":["high"],"supports_tools":True}]
    with patch("src.apps.agent.llm.list_available_models",return_value=models):
        profile=await sync_to_async(configuration.create_profile)(owner,{**data,"client_request_id":str(uuid4())})
    child=await sync_to_async(subagent_runner.spawn_sync)(owner,session.pk,None,role_key=profile["role_key"],task="独立核对当前工作流的状态与证据并返回核对结果",parent_profile=parent,model=parent_model)
    await sync_to_async(AgentSubagent.objects.get)(pk=child)
    await sync_to_async(configuration.AgentSubagentProfile.objects.filter(pk=profile["id"]).update)(system_prompt="LATE_CHANGE",enabled=False)
    observed={}
    class Agent:
        """记录真实运行参数，不调用外部推理服务。"""
        async def run(self,prompt,*,deps,usage_limits):
            """保存子代理收到的画像。"""
            observed["instructions"]=deps.configuration_instructions
            observed["context_model"]=deps.model
            assert deps.context_window == 65536
            return SimpleNamespace(output="核对完成")
    def build(model,profile,**kwargs):
        """捕获角色和实际工具名单。"""
        observed.update(kwargs);observed["model"]=model
        return Agent(),profile
    with patch("src.apps.agent.llm.resolve_model",return_value=SimpleNamespace(model=chosen_model, context_window=65536)) as resolve,patch.object(subagent_runner,"_builder",return_value=build):
        await subagent_runner.run_subagent(child,model=parent_model,parent_profile=parent)
    resolve.assert_called_once_with("selected","coding",purpose="subagent",options={"thinking_mode":"high"})
    assert observed["model"] is chosen_model and observed["context_model"] is chosen_model
    assert observed["role_prompt"]==data["system_prompt"]
    assert observed["allowed_tool_names"]==("read_plan",)
    assert "FOREIGN_GUIDANCE" not in observed["instructions"]
    if inject:
        assert "GLOBAL_GUIDANCE" in observed["instructions"] and "OWNER_GUIDANCE" in observed["instructions"]
    else: assert observed["instructions"]==""
    record=await sync_to_async(AgentSubagent.objects.get)(pk=child)
    assert record.status=="completed" and record.result_redacted=="核对完成"
