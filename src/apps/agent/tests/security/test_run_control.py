from contextlib import asynccontextmanager
from datetime import timedelta
from unittest.mock import patch

import pytest
from channels.db import database_sync_to_async
from django.utils import timezone

from src.apps.agent import agents, repositories as repo
from src.apps.agent.models import AgentToolCall, AgentMessage, RunStatus
from src.apps.agent.serializers import AgentResumeSerializer
from src.apps.agent.services import chat
from src.apps.agent.services.run_failure import record_run_failure
from src.apps.agent.services.workflow import prepare_turn, read_workflow, finish_or_continue
from src.apps.agent.tests.security.test_history_search_api import users, client_for
from src.apps.agent.tests.test_history_feed import _StubStream, _StubResolved, _make_profile, _prepare, owner


def test_steer_is_owned_idempotent_and_ordered(users):
    member, other, denied = users
    session = repo.create_session(member)
    run = repo.create_run(session.pk, user_message="检查服务")
    foreign = repo.create_run(repo.create_session(other).pk, user_message="另一个任务")
    url = f"/api/agent/sessions/{session.pk}/workflow"
    data = {"run_id": str(run.pk), "request_id": "edit-1", "content": "只检查节点 A"}

    def post(user, **changes):
        return client_for(user).post(url, {**data, **changes}, format="json")

    assert post(other).status_code == 404
    assert post(denied).status_code == 403
    assert post(member, run_id=foreign.pk).status_code == 404
    assert post(member, user_id=other.pk).status_code == 400
    assert post(member, content=17).status_code == 400
    first = post(member)
    assert first.status_code == 200, first.content
    assert post(member).json()["data"] == first.json()["data"]
    assert post(member, content="另一条指令").status_code == 409
    second = post(member, request_id="edit-2", content="按时间排序")
    assert second.status_code == 200
    result = dict(text="已完成", tool_calls=[], metadata={}, token_usage=None)
    message, pending = finish_or_continue(session.pk, run.pk, 0, **result)
    assert message is None
    assert pending == [(first.json()["data"]["seq"], data["content"]), (second.json()["data"]["seq"], "按时间排序")]
    message, pending = finish_or_continue(session.pk, run.pk, pending[-1][0], **result)
    assert message.role == "assistant" and not pending
    assert post(member, request_id="late").status_code == 409
    assert post(member).json()["data"] == first.json()["data"]
    assert len(repo.list_messages(member, session.pk)) == 3


def test_resume_requires_interrupted_latest_run_and_does_not_replay_writes(users):
    member, other, denied = users
    session = repo.create_session(member)
    first, _, _ = prepare_turn(member, session.pk, "查看训练状态")
    assert not AgentResumeSerializer(data={"type": "chat.resume", "run_id": first, "user_id": other.pk}).is_valid()
    assert AgentResumeSerializer(data={"type": "chat.resume", "run_id": str(first)}).is_valid()
    with pytest.raises(repo.VersionConflict):
        prepare_turn(member, session.pk, "重复提交")
    AgentToolCall.objects.create(
        run_id=first, session=session, user=member, tool_name="start_job", status="completed",
        result_redacted={"job_id": "job-17", "password": "hidden-pass"},
    )
    record_run_failure(first, stale_before=timezone.now()+timedelta(seconds=1), error="执行器离线")
    assert read_workflow(member, session.pk)["interrupted_run_id"] == str(first)
    with pytest.raises(repo.NotFound):
        prepare_turn(other, session.pk, "", resume_id=first)
    with pytest.raises(PermissionError):
        prepare_turn(denied, session.pk, "", resume_id=first)
    with pytest.raises(repo.VersionConflict):
        prepare_turn(member, session.pk, "", resume_id=first+1)
    resumed, prompt, seq = prepare_turn(member, session.pk, "", resume_id=first)
    assert resumed != first and seq == 2
    assert "job-17" in prompt and "hidden-pass" not in prompt
    assert read_workflow(member, session.pk)["interrupted_run_id"] is None
    assert len(repo.list_messages(member, session.pk)) == 2
    with pytest.raises(repo.VersionConflict):
        prepare_turn(member, session.pk, "", resume_id=first)
    assert AgentToolCall.objects.filter(session=session).count() == 1


def test_prepare_turn_rolls_back_if_message_cannot_be_saved(users):
    member = users[0]
    session = repo.create_session(member)
    with patch.object(repo, "append_message", side_effect=RuntimeError("failed")):
        with pytest.raises(RuntimeError):
            prepare_turn(member, session.pk, "查看状态")
    assert not session.runs.exists()


@pytest.mark.django_db(transaction=True)
@pytest.mark.asyncio
async def test_steering_restarts_with_pending_user_message_once(owner, monkeypatch):
    session, run, consumer = await database_sync_to_async(_prepare)(owner, messages=[{"role": "user", "content": "本轮提问"}])
    calls = []

    class Agent:
        @asynccontextmanager
        async def run_stream(self, prompt, *, deps, message_history):
            calls.append((prompt, deps.steering_seq))
            if len(calls) == 1:
                await database_sync_to_async(repo.append_message)(
                    session.pk, role="user", content="只列出错误", run_id=run.pk, metadata={"steering": True},
                )
            yield _StubStream("正在检查" if len(calls) == 1 else "没有错误")

    monkeypatch.setattr(chat, "_build_profile", lambda *args, **kwargs: _make_profile(owner, session.pk, run.pk))
    monkeypatch.setattr(agents, "build_agent", lambda model, profile: (Agent(), profile))
    await chat._stream_run(consumer, owner, str(session.pk), run.pk, _StubResolved(), "本轮提问", "检查")
    await run.arefresh_from_db()
    assert run.status == RunStatus.COMPLETED
    update = await AgentMessage.objects.aget(run=run, metadata__steering=True)
    assert calls == [("本轮提问", 0), ("只列出错误", update.seq)]
    assert (await AgentMessage.objects.aget(run=run, role="assistant")).content_redacted == "没有错误"


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_write_checkpoint_precedes_effect_and_replay_never_reexecutes(owner):
    from src.apps.agent.tools.base import ToolContext, RiskLevel, ToolSpec, ToolOutcome
    from src.apps.agent.tools.gate import execute_tool, _reserve_write

    session = await database_sync_to_async(repo.create_session)(owner)
    run = await database_sync_to_async(repo.create_run)(session.pk, user_message="写入")
    context = ToolContext(user=owner, user_id=owner.pk, session_id=session.pk, run_id=run.pk)
    effects = []
    def write(args, ctx):
        assert AgentToolCall.objects.filter(run=run, call_id="once", status="executing").exists()
        effects.append(args["value"])
        return {"receipt": "confirmed", "password": "private-value"}

    spec = ToolSpec(name="checkpoint_write", description="Write", handler=write, risk_level=RiskLevel.WRITE,
                    required_permission="", parameters_schema={"type": "object", "properties": {"value": {"type": "string"}}})
    args = {"value": "a"}
    first = await execute_tool(spec, args, context, call_id="once")
    replay = await execute_tool(spec, args, context, call_id="once")
    assert first.outcome == replay.outcome == ToolOutcome.SUCCESS, first.payload
    assert first.tool_call_id == replay.tool_call_id and first.payload == replay.payload
    assert "private-value" not in str(replay.payload)
    assert (await execute_tool(spec, {"value": "b"}, context, call_id="once")).outcome == ToolOutcome.DENIED
    await database_sync_to_async(_reserve_write)(spec, args, context, "interrupted")
    uncertain = await execute_tool(spec, args, context, call_id="interrupted")
    assert uncertain.payload["status"] == "executing"
    assert effects == ["a"]
