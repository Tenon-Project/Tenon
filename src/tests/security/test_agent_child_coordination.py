import asyncio

import pytest
from asgiref.sync import sync_to_async
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart
from pydantic_ai.models.function import FunctionModel

from src.apps.agent import repositories as repo
from src.apps.agent.agents import AgentProfile
from src.apps.agent.models import AgentMessage, AgentSubagent
from src.apps.agent.services import subagent_runner as runner
from src.apps.agent.tests.security.test_history_search_api import users, client_for
from src.apps.agent.tests.test_subagent import owner, parent_session
from src.apps.agent.tests.test_workspace import fake_store


def profile_for(user):
    return AgentProfile.of(username=user.userName, user=user, user_id=user.pk, mode="accept_edits")


def test_child_steering_http_scope_and_idempotency(users):
    member, other, denied = users
    session = repo.create_session(member)
    child = runner.spawn_sync(member, session.pk, None, role_key="general", task="核对",
                              parent_profile=profile_for(member), model=None)
    def send(user, target=session.pk, **patch):
        return client_for(user).post(f"/api/agent/sessions/{target}/workflow", {
            "subagent_id": str(child), "content": "只读", "request_id": "scope-1", **patch,
        }, format="json")

    assert send(denied).status_code == 403
    assert send(other, repo.create_session(other).pk).status_code == 403
    assert send(member, repo.create_session(member).pk).status_code == 403
    assert send(member, run_id=1).status_code == 400
    assert send(member, user_id=member.pk).status_code == 400
    first = send(member)
    assert first.status_code == 200, first.content
    assert send(member).json()["data"] == first.json()["data"]
    assert send(member, content="更改范围").status_code == 409
    AgentSubagent.objects.filter(pk=child).update(status="cancelled")
    assert send(member, request_id="late").status_code == 409
    assert send(member).status_code == 200


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_midflight_correction_and_duplicate_delivery(owner, parent_session, monkeypatch):
    monkeypatch.setattr(runner, "build_agent_ref", None)
    entered, release = asyncio.Event(), asyncio.Event()
    turns = []

    async def respond(messages, info):
        turns.append(str(messages))
        if len(turns) == 1:
            entered.set()
            await release.wait()
            return ModelResponse(parts=[TextPart("初步检查")])
        return ModelResponse(parts=[TextPart("已核对新目标")])

    parent = profile_for(owner)
    model = FunctionModel(respond)
    child = await sync_to_async(runner.spawn_sync)(owner, parent_session.pk, None, role_key="general",
        task="核对原目标", parent_profile=parent, model=model)
    task = asyncio.create_task(runner.run_subagent(child, parent_profile=parent, model=model))
    try:
        await asyncio.wait_for(entered.wait(), timeout=5)
        await runner.run_subagent(child, parent_profile=parent, model=model)
        await sync_to_async(runner.steer_child)(child, owner.pk, parent_session.pk,
            content="改为新目标", request_id="update")
    finally:
        release.set()
        await task
    record = await AgentSubagent.objects.aget(pk=child)
    assert record.status == "completed", record.error_message
    assert len(turns) == 2 and "改为新目标" in turns[1] and "初步检查" in turns[1]
    assert await AgentMessage.objects.filter(session_id=record.child_session_id, role="assistant").acount() == 1
    assert not await runner.interrupt_subagent(child)


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_shared_writer_reviewer_and_private_child(owner, parent_session, fake_store, monkeypatch):
    monkeypatch.setattr(runner, "build_agent_ref", None)
    for mode, role, tool in (("shared_write", "executor", "workspace_create"),
                             ("shared_read", "reviewer", "workspace_read"),
                             ("private", "reviewer", "workspace_read")):
        seen = []

        def respond(messages, info):
            seen.append(str(messages[-1]))
            if len(seen) == 1:
                return ModelResponse(parts=[ToolCallPart("search_tools", {"query": "workspace"})])
            if len(seen) == 2:
                args = {"path": "result.md"}
                if mode == "shared_write":
                    args["content"] = "verification-marker"
                return ModelResponse(parts=[ToolCallPart(tool, args)])
            return ModelResponse(parts=[TextPart("完成")])

        result = await runner.spawn_and_wait(owner, parent_session.pk, None, role_key=role,
            task="检查文件", parent_profile=profile_for(owner), model=FunctionModel(respond), workspace=mode)
        record = await AgentSubagent.objects.aget(pk=result.subagent_id)
        assert record.status == "completed", record.error_message
        assert tool in record.metadata["allowed_tools"]
        if role == "reviewer":
            assert "workspace_create" not in record.metadata["allowed_tools"]
            assert ("verification-marker" in seen[-1]) == (mode == "shared_read"), seen[-1]
