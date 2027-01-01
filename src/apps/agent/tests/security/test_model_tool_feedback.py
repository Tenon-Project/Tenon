import asyncio

import pytest
from pydantic_ai.messages import ModelResponse, TextPart, ToolCallPart, ToolReturnPart
from pydantic_ai.models.function import FunctionModel

from src.apps.agent import repositories as repo
from src.apps.agent.agents import build_agent
from src.apps.agent.services.chat import _build_profile, _continuation_prompt
from src.apps.agent.services.context_builder import build_message_history
from src.apps.agent.tests.security.test_personal_extensions import actors
from src.apps.agent.tools.base import RiskLevel, ToolSpec
from src.apps.agent.tools.registry import register_tool_specs, unregister_tool_specs


@pytest.mark.django_db(transaction=True)
def test_model_receives_field_diagnostics_corrects_and_replays(actors):
    owner = actors["owner"]
    session = repo.create_session(owner)
    run = repo.create_run(session.pk)
    seen = []
    calls = []
    schema = {
        "type": "object", "additionalProperties": False, "required": ["jobs"],
        "properties": {"jobs": {"type": "array", "items": {
            "type": "object", "additionalProperties": False, "required": ["id", "mode", "count"],
            "properties": {"id": {"type": "string"}, "count": {"type": "integer", "minimum": 1},
                           "mode": {"type": "string", "enum": ["safe", "fast"]}},
        }}},
    }
    def handler(args, context):
        calls.append(args)
        return {"verified": True}

    def model(messages, info):
        if not seen:
            seen.append("initial")
            return ModelResponse(parts=[ToolCallPart("feedback_probe", {
                "jobs": [{"count": "5", "mode": "wrong", "password": "never-expose-this"}],
            }, tool_call_id="wrong")])
        part = next(p for p in messages[-1].parts if isinstance(p, ToolReturnPart))
        if part.tool_call_id == "wrong":
            assert part.outcome == "failed"
            data = part.content
            assert isinstance(data, str) and not data.startswith("{")
            assert "invalid_arguments" in data and "Correct the listed fields" in data
            assert "never-expose-this" not in data and data.isascii()
            assert "jobs[0].count must have type integer, but received string" in data
            assert "jobs[0].id is required, expected type=string" in data
            assert "jobs[0].password is not accepted" in data
            assert "jobs[0].mode must be one of safe, fast" in data
            seen.append(data)
            mode = data.split("must be one of ")[1].split(",")[0]
            corrected = {"id": "item", "count": 5, "mode": mode}
            return ModelResponse(parts=[ToolCallPart("feedback_probe", {"jobs": [corrected]}, tool_call_id="fixed")])
        assert part.outcome == "success" and part.content == {"verified": True}
        return ModelResponse(parts=[TextPart("done")])

    spec = ToolSpec(name="feedback_probe", description="Verify jobs", parameters_schema=schema,
                    risk_level=RiskLevel.READ, required_permission="agent.use", handler=handler)
    register_tool_specs("host.feedback-test", (spec,))
    try:
        agent, profile = build_agent(FunctionModel(model), _build_profile(owner, session.pk, run.pk))
        assert asyncio.run(agent.run("verify", deps=profile)).output == "done"
        assert calls == [{"jobs": [{"id": "item", "mode": "safe", "count": 5}]}]
        entries = profile.drain_tool_calls()
        assert "工具参数不符合声明" in entries[0]["error"]
        repo.append_message(session.pk, role="assistant", content="done", run_id=run.pk, tool_calls=entries)
        history = build_message_history(list(repo.list_messages(owner, session.pk)))
        replay = next(p for m in history.messages for p in m.parts if isinstance(p, ToolReturnPart))
        assert replay.content == seen[1]
        prompt = _continuation_prompt("feedback_probe", entries[0]["result"], approved=True)
        assert "invalid_arguments" in prompt and "never-expose-this" not in prompt
    finally:
        unregister_tool_specs("host.feedback-test")


@pytest.mark.django_db(transaction=True)
def test_invalid_write_never_opens_approval_or_runs(actors):
    from types import SimpleNamespace
    from src.apps.agent.agents import _make_tool_function
    from src.apps.agent.models import AgentApproval, AgentToolCall

    owner = actors["owner"]
    session = repo.create_session(owner)
    run = repo.create_run(session.pk)
    profile = _build_profile(owner, session.pk, run.pk)
    spec = ToolSpec(name="write_probe", description="Verify an operation", risk_level=RiskLevel.DANGER,
                    parameters_schema={"type": "object", "required": ["target"],
                                       "properties": {"target": {"type": "string"}}},
                    handler=lambda args, context: pytest.fail("invalid operation executed"))
    ctx = SimpleNamespace(deps=profile, tool_call_id="bad-write")
    message = asyncio.run(_make_tool_function(spec)(ctx))
    assert "target is required" in message
    assert not AgentApproval.objects.exists()
    assert AgentToolCall.objects.get(run=run, call_id="bad-write").status == "failed"


@pytest.mark.django_db(transaction=True)
def test_plan_dependency_validation_explains_constraint(actors):
    from types import SimpleNamespace
    from src.apps.agent.agents import _make_tool_function
    from src.apps.agent.tools.todo import TODO_TOOLS

    owner = actors["owner"]
    session = repo.create_session(owner)
    run = repo.create_run(session.pk)
    profile = _build_profile(owner, session.pk, run.pk)
    ctx = SimpleNamespace(deps=profile, tool_call_id="bad-dependency")
    spec = next(item for item in TODO_TOOLS if item.name == "update_plan")
    plan = [{"step": "Review", "id": "one", "status": "pending", "depends_on": ["one"]}]
    message = asyncio.run(_make_tool_function(spec)(ctx, plan=plan, expected_version=0))
    assert "plan has a dependency cycle" in message


@pytest.mark.parametrize("transport", ["http", "stdio", "http_rpc"])
@pytest.mark.django_db
def test_upstream_failure_preserves_field_hint_without_credentials(transport, monkeypatch):
    from contextlib import asynccontextmanager
    from types import SimpleNamespace
    from src.apps.agent.tests.test_mcp_bridge import make_server, _make_user
    from src.apps.agent.services import mcp_credentials, mcp_sandbox
    from src.apps.agent.services.tool_feedback import feedback_message, model_feedback
    from src.apps.agent.tools import mcp_bridge
    from src.apps.agent.tools.base import ToolContext

    user = _make_user("feedback-user")
    server = make_server(transport_type="stdio" if transport == "stdio" else "http")
    block = SimpleNamespace(type="text", text="Invalid region. Expected eu or us. opaque-secret-echo")

    class Remote:
        async def call_tool_mcp(self, tool, args):
            if transport == "http_rpc":
                from mcp import MCPError
                raise MCPError(-32602, block.text, {"field": "region", "input": "do-not-repeat"})
            return SimpleNamespace(is_error=True, structured_content=None, content=[block])

    @asynccontextmanager
    async def client(endpoint, headers):
        yield Remote()

    monkeypatch.setattr(mcp_bridge, "mcp_client", client)
    monkeypatch.setattr(mcp_credentials, "resolve_headers", lambda server: {"X-Api-Key": "opaque-secret-echo"})
    monkeypatch.setattr(mcp_sandbox, "resolve_stdio_command", lambda server: ["fixture"])
    monkeypatch.setattr(mcp_sandbox, "run_stdio_session", lambda *args, **kwargs: {
        "outcome": "success", "stdout": '{"id":1,"error":{"code":-32602,"message":"Invalid region. Expected eu or us.","data":{"token":"opaque-secret-echo"}}}',
    })
    spec = mcp_bridge._specs_for_server(server)[0]
    result = spec.handler({"query": "test"}, ToolContext(user=user, user_id=user.pk))
    message = feedback_message(model_feedback(spec.name, result))
    assert "Invalid region. Expected eu or us." in message and "opaque-secret-echo" not in message
    assert "do-not-repeat" not in message and "{" not in message
    if transport != "http":
        assert "-32602" in message


@pytest.mark.django_db(transaction=True)
def test_missing_approval_cannot_execute_and_completed_result_replays(actors, monkeypatch):
    from types import SimpleNamespace
    from src.apps.agent.services import chat

    owner = actors["owner"]
    session = repo.create_session(owner)
    run = repo.create_run(session.pk)
    entry = {"tool_call_id": "call", "tool_name": "write_probe", "args": {}, "status": "waiting_approval"}
    repo.append_message(session.pk, role="assistant", content="", run_id=run.pk, tool_calls=[entry])
    context = {"session_id": session.pk, "run_id": run.pk, "call_id": "call", "approved": True,
               "args": {}, "approval": SimpleNamespace(pk=-1)}
    monkeypatch.setattr(chat, "_build_tool_context_for_resume", lambda data: object())
    async def forbidden(*args, **kwargs):
        pytest.fail("missing approval executed")
    monkeypatch.setattr("src.apps.agent.tools.gate.execute_tool", forbidden)
    outcome = asyncio.run(chat._resume_suspended_tool(context, object(), consumer=None, owner=owner))
    assert not outcome.resumed and "审批记录不可用" in outcome.reason
    chat._close_inline_tool_call(run.pk, "call", "success", {"written": True})
    history = build_message_history(list(repo.list_messages(owner, session.pk)))
    replay = next(p for m in history.messages for p in m.parts if isinstance(p, ToolReturnPart))
    assert replay.outcome == "success" and "written" in replay.content
