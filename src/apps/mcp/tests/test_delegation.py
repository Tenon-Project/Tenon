import asyncio
from datetime import timedelta

import pytest
from django.utils import timezone
from pydantic_ai.models.test import TestModel

from src.apps.agent.llm import ResolvedModel
from src.apps.agent.tests.test_workspace import fake_store
from src.apps.agent.models import AgentRun, AgentMessage
from src.apps.core.api_key.models import _RiskMax
from src.apps.mcp.services import catalog, delegation, executor
from src.apps.mcp.tests.conftest import _issue_identity, _make_api_key

pytestmark = pytest.mark.django_db(transaction=True)


def _call(key, name, args):
    identity = _issue_identity(key, key.subject_user, level="write")
    rows = catalog.list_tools(subject_user_id=key.subject_user_id, token_level=identity.risk_level,
                              risk_max_level=_RiskMax.level(key.risk_max))
    return asyncio.run(executor.execute_call(identity=identity, rows=rows, name=name, args=args))


@pytest.fixture
def queue(monkeypatch):
    entries = []
    monkeypatch.setattr(delegation.TaskQueue, "enqueue", lambda **kwargs: entries.append(kwargs))
    monkeypatch.setattr(delegation, "resolve_model", lambda *args, **kwargs: ResolvedModel(
        TestModel(call_tools=[], custom_output_text="检查完成"), "test", "local", "test", 32000,
    ))
    return entries


def test_delegation_worker_stream_and_key_isolation(mcp_key, queue):
    key, _ = mcp_key
    args = {"request_id": "abc", "task": "查看节点状态"}
    result = _call(key, "agent_delegate", args)
    assert result.outcome.value == "success", result.payload
    assert result.payload["status"] == "queued"
    task = {"agent_task_id": result.payload["agent_task_id"]}
    assert _call(key, "agent_delegate", args).payload == result.payload
    assert len(queue) == 1
    assert _call(key, "agent_delegate", {**args, "task": "修改节点"}).outcome.value != "success"
    foreign, _ = _make_api_key(key.subject_user, key.subject_user, name="another-key")
    assert _call(foreign, "agent_task_status", task).outcome.value == "denied"
    assert _call(foreign, "agent_task_cancel", task).outcome.value == "denied"
    payload = queue[0]["payload"]
    assert delegation.handle_delegation(payload)["status"] == "completed"
    assert delegation.handle_delegation(payload) == {"skipped": True}
    final = _call(key, "agent_task_status", task)
    assert final.payload["answer"] == "检查完成"
    assert AgentMessage.objects.filter(run_id=payload["run_id"]).count() == 2


def test_tick_recovers_undelivered_run_without_restarting_execution(mcp_key, queue, monkeypatch):
    key, _ = mcp_key

    def offline(**kwargs):
        raise delegation.WorkerQueueUnavailable("offline")

    with monkeypatch.context() as patch:
        patch.setattr(delegation.TaskQueue, "enqueue", offline)
        result = _call(key, "agent_delegate", {"request_id": "lost", "task": "检查节点"})
    assert result.payload["status"] == "queued"
    run = AgentRun.objects.filter(pk=result.payload["agent_task_id"])
    old = timezone.now() - timedelta(minutes=2)
    run.update(updated_at=old)
    delegation.triggers.tick({})
    delegation.triggers.tick({})
    assert len(queue) == 1
    assert queue[0]["coalesce_key"] == queue[0]["idempotency_key"]
    assert delegation._claim(queue[0]["payload"]["run_id"])
    run.update(updated_at=old)
    delegation.triggers.tick({})
    assert len(queue) == 1


def test_cancel_prevents_dispatch_and_read_token_cannot_delegate(mcp_key, queue):
    key, _ = mcp_key
    rows = catalog.list_tools(subject_user_id=key.subject_user_id, token_level=0, risk_max_level=3)
    assert set(delegation.OPERATIONS).isdisjoint(row.name for row in rows)
    receipt = _call(key, "agent_delegate", {"request_id": "cancel", "task": "读取日志"})
    result = _call(key, "agent_task_cancel", {"agent_task_id": receipt.payload["agent_task_id"]})
    assert result.payload["status"] == "cancelled"
    assert delegation.handle_delegation(queue[0]["payload"]) == {"skipped": True}


def test_revocation_before_worker_prevents_execution(mcp_key, queue):
    key, _ = mcp_key
    _call(key, "agent_delegate", {"request_id": "revoke", "task": "读取日志"})
    key.is_active = False
    key.save(update_fields=["is_active"])
    payload = queue[0]["payload"]
    assert delegation.handle_delegation(payload)["status"] == "failed"
    assert not AgentRun.objects.get(pk=payload["run_id"]).tool_calls.exists()


def test_queued_follow_up_runs_once_and_preserves_order(mcp_key, queue):
    key, _ = mcp_key
    first = _call(key, "agent_delegate", {"request_id": "start", "task": "查看节点状态"})
    task = {"agent_task_id": first.payload["agent_task_id"]}
    for request in ["next", "next", "last"]:
        assert _call(key, "agent_task_queue", {**task, "content": request, "request_id": request}).outcome.value == "success"
    assert _call(key, "agent_task_status", task).payload["queued_messages"] == 2
    for i in range(3):
        assert delegation.handle_delegation(queue[i]["payload"])["status"] == "completed"
    assert len(queue) == 3
    assert list(AgentMessage.objects.filter(session_id=first.payload["session_id"], role="user")
                .order_by("seq").values_list("content_redacted", flat=True)) == ["查看节点状态", "next", "last"]
    assert _call(key, "agent_task_status", task).payload["next_agent_task_id"] == str(queue[1]["payload"]["run_id"])


def test_manual_resume_after_interruption_is_idempotent(mcp_key, queue):
    from datetime import timedelta
    from django.utils import timezone
    from src.apps.agent.services.run_failure import record_run_failure

    key, _ = mcp_key
    result = _call(key, "agent_delegate", {"request_id": "restart", "task": "检查训练进度"})
    task = {"agent_task_id": result.payload["agent_task_id"]}
    run = delegation._claim(queue[0]["payload"]["run_id"])
    assert record_run_failure(run.pk, error="心跳中断", stale_before=timezone.now() + timedelta(seconds=1))
    resumed = _call(key, "agent_task_resume", task)
    assert resumed.outcome.value == "success", resumed.payload
    assert _call(key, "agent_task_resume", task).payload == resumed.payload
    assert len(queue) == 2
    assert delegation.handle_delegation(queue[-1]["payload"])["status"] == "completed"
    assert AgentMessage.objects.filter(session_id=run.session_id, role="user").count() == 1


def test_panel_abort_delegation_notifies_once_and_checks_owner(mcp_key, queue, monkeypatch):
    from types import SimpleNamespace
    from unittest.mock import AsyncMock
    from src.apps.agent.services import chat
    from src.apps.agent.services.workflow import cancel_delegation

    key, _ = mcp_key
    result = _call(key, "agent_delegate", {"request_id": "abort", "task": "查看状态"})
    session_id = result.payload["session_id"]
    broadcast = AsyncMock()
    monkeypatch.setattr(chat, "_broadcast_session_event", broadcast)
    assert cancel_delegation(key.subject_user_id + 1, session_id) is None
    consumer = SimpleNamespace(user_id=key.subject_user_id, session_id=session_id, send_envelope=AsyncMock())
    asyncio.run(chat.handle_abort(consumer, {}))
    payload = {"run_id": result.payload["agent_task_id"], "seq": 2}
    consumer.send_envelope.assert_awaited_once_with(chat.EventType.RUN_CANCELLED, payload)
    broadcast.assert_awaited_once_with(session_id, chat.EventType.RUN_CANCELLED, payload)
    assert cancel_delegation(key.subject_user_id, session_id) is None
    assert delegation.handle_delegation(queue[0]["payload"]) == {"skipped": True}


def test_unclaimed_follow_up_can_be_resumed_after_worker_loss(mcp_key, queue, monkeypatch):
    from datetime import timedelta
    from django.utils import timezone
    from src.apps.agent.services.maintenance import reclaim_stale_runs

    key, _ = mcp_key
    result = _call(key, "agent_delegate", {"request_id": "abc", "task": "查看状态"})
    task = {"agent_task_id": result.payload["agent_task_id"]}
    _call(key, "agent_task_queue", {**task, "request_id": "more", "content": "检查日志"})
    with monkeypatch.context() as context:
        context.setattr(delegation, "_dispatch", lambda run: None)
        assert delegation.handle_delegation(queue[0]["payload"])["status"] == "completed"
    follow = _call(key, "agent_task_status", task).payload["next_agent_task_id"]
    assert len(queue) == 1
    assert reclaim_stale_runs(minutes=1, now=timezone.now() + timedelta(minutes=2)) == 1
    assert delegation.handle_delegation({"run_id": int(follow)}) == {"skipped": True}
    assert _call(key, "agent_task_resume", {"agent_task_id": follow}).payload["status"] == "queued"
    assert delegation.handle_delegation(queue[1]["payload"])["status"] == "completed"


def test_direct_workspace_uses_credential_session_and_records_audit(mcp_key, fake_store):
    from src.apps.agent.models import AgentToolCall

    key, _ = mcp_key
    path = "report.md"
    created = _call(key, "workspace_create", {"path": path, "content": "first report"})
    assert created.outcome.value == "success", created.payload
    read = _call(key, "workspace_read", {"path": path})
    assert read.payload["content"] == "first report"
    audit = AgentToolCall.objects.get(pk=created.tool_call_id)
    assert audit.session_id and audit.session.user_id == key.subject_user_id
    other, _ = _make_api_key(key.subject_user, key.subject_user, name="another-workspace")
    assert _call(other, "workspace_list", {}).payload["entries"] == []
    assert _call(other, "workspace_read", {"path": path, "session_id": audit.session_id}).outcome.value != "success"
    assert _call(key, "workspace_read", {"path": path}).payload["content"] == "first report"


def test_plan_round_trip_within_credential(mcp_key):
    key, _ = mcp_key
    version = _call(key, "read_plan", {}).payload["version"]
    plan = [{"step": "检查服务", "status": "in_progress"}]
    saved = _call(key, "update_plan", {"expected_version": version, "plan": plan})
    assert saved.outcome.value == "success", saved.payload
    assert _call(key, "read_plan", {}).payload["plan"] == plan


def test_delegated_child_corrections_are_bound_to_task(mcp_key, queue):
    from src.apps.agent.agents import AgentProfile
    from src.apps.agent.services.subagent_runner import spawn_sync

    key, _ = mcp_key
    owner = key.subject_user
    rows = catalog.list_tools(subject_user_id=owner.pk, token_level=3, risk_max_level=3)
    assert {"agent_delegate", "agent_task_steer", "context_status"} <= {row.name for row in rows}
    for name in ("ask_user", "compact_context", "steer_subagent", "spawn_subagent"):
        assert not catalog.find_tool_row(rows, name)
        assert catalog.lookup_tool(name) is None
    assert _call(key, "context_status", {}).outcome.value == "success"
    first = _call(key, "agent_delegate", {"request_id": "a", "task": "核对"}).payload
    other = _call(key, "agent_delegate", {"request_id": "b", "task": "复核"}).payload
    run = delegation._claim(int(first["agent_task_id"]))
    profile = AgentProfile.of(username=owner.userName, user=owner, user_id=owner.pk)
    child = spawn_sync(owner, run.session_id, run.pk, task="核对", role_key="general",
                       model=None, parent_profile=profile)
    task = {"agent_task_id": str(run.pk)}
    assert _call(key, "agent_task_status", task).payload["subagents"][0]["subagent_id"] == str(child)
    data = {**task, "subagent_id": str(child), "request_id": "c", "content": "只读"}
    assert _call(key, "agent_task_steer", data).outcome.value == "success"
    data["agent_task_id"] = other["agent_task_id"]
    assert _call(key, "agent_task_steer", data).outcome.value == "denied"


def test_interval_tick_deduplicates_and_honors_pause_and_revocation(mcp_key, queue, monkeypatch):
    from src.apps.mcp.services import triggers
    from types import SimpleNamespace

    now = 1800000000
    monkeypatch.setattr(triggers, "time", SimpleNamespace(time=lambda: now))
    key, _ = mcp_key
    args = {"source": "interval", "interval_seconds": 60, "request_id": "hourly", "task": "检查日志"}
    created = _call(key, "agent_trigger_create", args)
    assert created.outcome.value == "success", created.payload
    assert _call(key, "agent_trigger_create", args).payload == created.payload
    assert _call(key, "agent_trigger_create", {**args, "task": "其他任务"}).outcome.value != "success"
    trigger = {"trigger_id": created.payload["trigger_id"]}
    triggers.tick({})
    assert not queue
    now += 190
    triggers.tick({})
    due = queue.pop()["payload"]
    started = triggers.handle(due)
    assert started["status"] == "queued"
    assert triggers.handle(due) == {"skipped": True}
    assert len(queue) == 1
    now += 60
    triggers.tick({})
    assert triggers.handle(queue.pop()["payload"]) == {"overlap": True}
    assert delegation.handle_delegation(queue.pop()["payload"])["status"] == "completed"
    assert _call(key, "agent_trigger_list", {}).payload["items"][0]["last_agent_task_id"] == started["agent_task_id"]
    now += 60
    triggers.tick({})
    paused = _call(key, "agent_trigger_change", {**trigger, "expected_version": 1, "status": "paused"})
    assert paused.payload["status"] == "paused"
    assert triggers.handle(queue.pop()["payload"]) == {"skipped": True}
    assert _call(key, "agent_trigger_change", {**trigger, "expected_version": 2, "status": "active"}).payload["version"] == 3
    triggers.tick({})
    key.is_active = False
    key.save(update_fields=["is_active"])
    assert triggers.handle(queue.pop()["payload"]) == {"paused": True}
    assert not queue


def test_event_relay_source_key_and_replay(mcp_key, queue):
    key, _ = mcp_key
    foreign, _ = _make_api_key(key.subject_user, key.subject_user, name="other-relay")
    trigger = _call(key, "agent_trigger_create", {
        "source": "pull_request", "task": "审阅合并请求", "request_id": "pr-review",
    }).payload
    event = {"trigger_id": trigger["trigger_id"], "source": "pull_request",
             "event_id": "pr-42", "content": "Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456"}
    assert _call(foreign, "agent_trigger_fire", event).outcome.value == "denied"
    assert _call(key, "agent_trigger_fire", {**event, "source": "email"}).outcome.value == "denied"
    result = _call(key, "agent_trigger_fire", event)
    assert result.outcome.value == "success", result.payload
    assert _call(key, "agent_trigger_fire", event).payload == result.payload
    assert _call(key, "agent_trigger_fire", {**event, "content": "changed"}).outcome.value != "success"
    assert len(queue) == 1
    run = AgentRun.objects.get(pk=result.payload["agent_task_id"])
    assert "untrusted" in run.user_message and "abcdefghijklmnopqrstuvwxyz" not in run.user_message
    assert delegation.handle_delegation(queue.pop()["payload"])["status"] == "completed"


@pytest.mark.parametrize("source", ["email", "pull_request", "webhook"])
def test_http_event_ingress(mcp_key, queue, source):
    import json
    from src.apps.mcp.tests.test_e2e_protocol import McpHttpRouter, _fallback_app, _issue_token_for, _asgi_post

    key, _ = mcp_key
    other, _ = _make_api_key(key.subject_user, key.subject_user, name="other-hook")
    trigger = _call(key, "agent_trigger_create", {
        "source": source, "task": "Review incoming event", "request_id": "create",
    }).payload
    event = {"trigger_id": trigger["trigger_id"], "source": source, "event_id": "evt1", "content": "untrusted text"}
    router = McpHttpRouter(_fallback_app)
    write = _issue_token_for(key, key.subject_user, "write")

    def post(body, token=write):
        status, raw, _ = _asgi_post(router, token=token, path="/api/mcp/events", body=json.dumps(body).encode())
        return status, json.loads(raw)

    assert post(event, "")[0] == 401
    assert post(event, _issue_token_for(key, key.subject_user, "read"))[0] == 403
    assert post(event, _issue_token_for(other, key.subject_user, "write"))[0] == 403
    assert post(dict(event, mode="full_access"))[0] == 400
    assert post(dict(event, trigger_id=1))[0] == 400
    assert not queue
    status, payload = post(event)
    assert status == 202, payload
    assert post(event) == (status, payload)
    assert len(queue) == 1
    assert set(payload) == {"status", "agent_task_id"}
    assert delegation.handle_delegation(queue.pop()["payload"])["status"] == "completed"
    assert "answer" not in post(event)[1]
    assert not queue


def test_raw_git_event_headers():
    from src.apps.mcp.services.webhooks import parse_event

    headers = [(b"x-tenon-trigger-id", b"42"), (b"x-github-event", b"pull_request"), (b"x-github-delivery", b"pr-1")]
    event = parse_event(headers, b'{"action":"opened"}')
    assert (event.source, event.event_id, event.trigger_id) == ("pull_request", "pr-1", "42")
    for invalid in (headers[:-1], headers + headers, headers + [(b"x-gitlab-event", b"push")]):
        with pytest.raises(ValueError):
            parse_event(invalid, b"{}")
