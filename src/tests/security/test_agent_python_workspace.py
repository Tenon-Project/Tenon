import json
import shutil
import subprocess

import pytest

from src.apps.agent.services import mcp_sandbox as sandbox
from src.apps.agent.tests.test_subagent import owner, parent_session
from src.apps.agent.tests.test_workspace import _ctx, fake_store, session, users
from src.apps.agent.tools import workspace


def test_sandbox_checks_input_scope_before_execution(fake_store, session, users, monkeypatch):
    alice, bob = users
    owner = _ctx(alice, session.pk)
    workspace._tool_create({"path": "inputs/data.txt", "content": "private"}, owner)
    monkeypatch.setattr(sandbox, "run_python_batch", lambda batch: pytest.fail("unexpected container"))
    for caller, args in (
        (_ctx(bob, session.pk), {"inputs": ["inputs/data.txt"]}),
        (owner, {"inputs": ["../other"]}), (owner, {"output": "/etc/passwd"}),
        (owner, {"image": "external"}), (owner, {"inputs": ["missing"]}),
    ):
        with pytest.raises((ValueError, PermissionError, LookupError)):
            workspace._tool_python({"code": "print(1)", **args}, caller)


@pytest.mark.skipif(not shutil.which("docker"), reason="需要 Docker")
def test_isolated_code_returns_only_requested_artifact(fake_store, session, users, monkeypatch):
    image = "python:3.11-slim"
    if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode:
        pytest.skip("需要本地 Python 沙箱镜像")
    monkeypatch.setenv(sandbox.IMAGE_ENV, image)
    context = _ctx(users[0], session.pk)
    workspace._tool_create({"path": "input/value.txt", "content": "21"}, context)
    workspace._tool_create({"path": "other.txt", "content": "private"}, context)
    args = {
        "inputs": ["input/value.txt"], "output": "answer.txt",
        "code": """import os, pathlib
assert os.getuid() == 65534
assert not pathlib.Path('/proc/net/route').read_text().splitlines()[1:]
import errno, socket
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
    assert sock.connect_ex(('192.0.2.1', 443)) == errno.ENETUNREACH
assert not pathlib.Path('other.txt').exists()
assert not pathlib.Path('/var/run/docker.sock').exists()
pathlib.Path('answer.txt').write_text(str(int(pathlib.Path('input/value.txt').read_text()) * 2))
print('verified')""",
    }
    result = workspace._tool_python(args, context)
    assert result["exit_code"] == 0 and result["stdout"].strip() == "verified"
    assert workspace._tool_read({"path": "answer.txt"}, context)["content"] == "42"
    with pytest.raises(ValueError):
        workspace._tool_python({**args, "code": "raise ValueError('failed')", "output": "bad.txt"}, context)
    with pytest.raises(ValueError):
        workspace._tool_read({"path": "bad.txt"}, context)
    monkeypatch.setattr(sandbox, "MAX_SESSION_SECONDS", 1)
    request = json.dumps({"files": {}, "code": "import time; time.sleep(20)", "output": None})
    assert sandbox.run_python_batch(request.encode())["timed_out"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_visual_input_is_native_and_not_copied_into_audit(owner, parent_session, fake_store):
    import base64
    from asgiref.sync import sync_to_async
    from pydantic_ai.messages import BinaryContent, ModelResponse, TextPart, ToolCallPart, UserPromptPart
    from pydantic_ai.models.function import FunctionModel
    from src.apps.agent.agents import AgentProfile, build_agent
    from src.apps.agent.security.sanitizer import sanitize_payload
    from src.apps.core.llm.governance import _messages_snapshot

    png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII="
    await sync_to_async(workspace._tool_create)(
        {"path": "page.png", "content": png, "encoding": "base64"}, _ctx(owner, parent_session.pk),
    )
    requests = []

    def respond(messages, info):
        requests.append(messages)
        if len(requests) == 1:
            return ModelResponse(parts=[ToolCallPart("search_tools", {"query": "workspace_view_image"})])
        if len(requests) == 2:
            return ModelResponse(parts=[ToolCallPart("workspace_view_image", {"path": "page.png"})])
        return ModelResponse(parts=[TextPart("已读取")])

    profile = AgentProfile.of(user=owner, user_id=owner.pk, username=owner.userName, session_id=parent_session.pk,
                              mode="read_only", tool_catalog=("workspace_view_image",))
    agent, bound = build_agent(FunctionModel(respond), profile)
    await agent.run("检查截图", deps=bound)
    images = [content for message in requests[-1] for part in message.parts
              if isinstance(part, UserPromptPart) and isinstance(part.content, list)
              for content in part.content if isinstance(content, BinaryContent)]
    assert len(images) == 1 and images[0].data == base64.b64decode(png)
    assert "iVBORw0KGgo" not in str(bound.tool_call_log)
    assert "iVBORw0KGgo" not in str(sanitize_payload(_messages_snapshot(requests[-1])))
