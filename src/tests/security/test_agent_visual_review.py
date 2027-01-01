import base64
import json
import shutil
import subprocess

import pytest

from src.apps.agent.services import mcp_sandbox as sandbox
from src.apps.agent.tests.test_subagent import owner, parent_session
from src.apps.agent.tests.test_workspace import _ctx, fake_store, session, users
from src.apps.agent.tools import workspace


@pytest.fixture
def renderer(monkeypatch):
    image = "tenon-agent-renderer:local"
    if not shutil.which("docker") or subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
        pytest.skip("需要本地渲染镜像")
    monkeypatch.setenv("TENON_AGENT_RENDER_IMAGE", image)


def test_only_named_session_inputs_can_be_rendered(fake_store, session, users, monkeypatch):
    ctx = _ctx(users[0], session.pk)
    workspace._tool_create({"path": "index.html", "content": "private"}, ctx)
    monkeypatch.setattr(sandbox, "run_render_batch", lambda batch: pytest.fail("unexpected container"))
    request = {"path": "index.html", "output": "review.png"}
    for patch in ({"assets": ["../secret"]}, {"assets": ["/etc/shadow"]}, {"page": 1}, {"height": True},
                  {"theme": "invalid"}, {"output": "../review.png"}, {"image": "external"}, {"click": "body"}):
        with pytest.raises((ValueError, PermissionError, LookupError)):
            workspace._tool_render({**request, **patch}, ctx)
    with pytest.raises((ValueError, PermissionError, LookupError)):
        workspace._tool_render(request, _ctx(users[1], session.pk))
    with pytest.raises(ValueError):
        sandbox.build_container_argv(["python3", "a\x00b"], image="example")
    with pytest.raises(sandbox.SandboxUnavailableError):
        sandbox.build_container_argv(["python3"], image="--privileged")


def test_bad_response_and_existing_artifact_are_not_published(fake_store, session, users, monkeypatch):
    ctx = _ctx(users[0], session.pk)
    workspace._tool_create({"path": "index.html", "content": "source"}, ctx)
    workspace._tool_create({"path": "review.png", "content": "original"}, ctx)
    request = {"path": "index.html", "output": "review.png"}
    for data in (b"not an image", b"\x89PNG\r\n\x1a\n"):
        result = {"image": base64.b64encode(data).decode(), "metrics": {}}
        monkeypatch.setattr(sandbox, "run_render_batch", lambda batch: {"outcome": "success", "stdout": json.dumps(result)})
        with pytest.raises((ValueError, FileExistsError)):
            workspace._tool_render(request, ctx)
    assert not ctx.model_images
    assert workspace.workspace_service.input_bytes(users[0], session.pk, "review.png") == b"original"


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_model_receives_screenshot_and_corrects_overflow(renderer, owner, parent_session, fake_store):
    from pydantic_ai.messages import BinaryContent, ModelResponse, TextPart, ToolCallPart, ToolReturnPart, UserPromptPart
    from pydantic_ai.models.function import FunctionModel
    from src.apps.agent.agents import AgentProfile, build_agent

    source = """<!doctype html><meta name="viewport" content="width=device-width">
    <button id="check" onclick="document.title='Checked'">Check</button>
    <div style="width:1500px;background:#fc0">Report</div>"""
    results = []

    def respond(messages, info):
        calls = [part for message in messages for part in message.parts if isinstance(part, ToolReturnPart)]
        if not calls:
            part = ToolCallPart("search_tools", {"query": "workspace_create"})
        elif calls[-1].tool_name == "search_tools":
            name = "workspace_replace" if results else "workspace_create"
            part = ToolCallPart(name, {"path": "page.html", "content": source.replace("1500px", "100%") if results else source})
        elif calls[-1].tool_name in ("workspace_create", "workspace_replace"):
            assert "workspace_render" in {tool.name for tool in info.function_tools}
            part = ToolCallPart("workspace_render", {"path": "page.html", "output": f"check{len(results)}.png",
                                                    "width": 390, "height": 700, "theme": "dark", "click": ["#check"]})
        else:
            assert isinstance(calls[-1].content, dict), str(calls[-1].content)[:500]
            metrics = calls[-1].content["metrics"]
            assert metrics["title"] == "Checked" and not metrics["runtime_errors"]
            images = [item for msg in messages for p in msg.parts if isinstance(p, UserPromptPart)
                      and isinstance(p.content, (list, tuple)) for item in p.content if isinstance(item, BinaryContent)]
            assert len(images) == len(results) + 1
            assert images[-1].data.startswith(b"\x89PNG")
            results.append(metrics["horizontal_overflow"])
            assert len(results) <= 2
            part = ToolCallPart("search_tools", {"query": "workspace_replace"}) if results[-1] else TextPart("Checked")
        return ModelResponse(parts=[part])

    profile = AgentProfile.of(user=owner, user_id=owner.pk, username=owner.userName, session_id=parent_session.pk,
                              mode="full_access", tool_catalog=("workspace_create", "workspace_render", "workspace_replace"))
    agent, bound = build_agent(FunctionModel(respond), profile)
    await agent.run("Review the page", deps=bound)
    assert results == [True, False]
