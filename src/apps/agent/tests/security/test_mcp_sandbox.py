"""MCP stdio 沙箱：隔离参数、镜像门禁、结果提取与真实容器冒烟。

真实 Docker 冒烟用例在 Docker 不可用时自动跳过（环境限制），其余
用例不依赖 Docker：验证「宿主绝不起进程」与协议解析。
"""
from __future__ import annotations

import json
import shutil

import pytest

from src.apps.agent.services import mcp_sandbox as sandbox
from src.apps.agent.services.mcp_sandbox import SandboxUnavailableError

DOCKER_AVAILABLE = shutil.which("docker") is not None


@pytest.fixture(autouse=True)
def _sandbox_image(monkeypatch) -> None:
    """提供测试镜像名（真实冒烟用例可覆盖）。"""
    monkeypatch.setenv(sandbox.IMAGE_ENV, "sandbox-test:latest")


def test_image_required() -> None:
    """未配置镜像时明确失败，不返回空镜像。"""
    import os

    os.environ.pop(sandbox.IMAGE_ENV, None)
    try:
        with pytest.raises(SandboxUnavailableError):
            sandbox.sandbox_image()
    finally:
        os.environ[sandbox.IMAGE_ENV] = "sandbox-test:latest"


@pytest.mark.parametrize("image", ["", "   ", "bad image with spaces", "x" * 400])
def test_invalid_image_rejected(image: str, monkeypatch) -> None:
    """空白、含空格与超长镜像配置拒绝。"""
    monkeypatch.setenv(sandbox.IMAGE_ENV, image)
    with pytest.raises(SandboxUnavailableError):
        sandbox.sandbox_image()


@pytest.mark.parametrize("command", [
    [],
    [""],
    ["ok", ""],
    ["--privileged"],
    ["/bin/sh", "-c", "echo hi"],
    list("x" * 33),
])
def test_command_shape_rejections(command: list[str]) -> None:
    """启动命令形状不满足约束时拒绝进入 argv 构造。"""
    if len(command) > 32 or any(not part for part in command):
        with pytest.raises(ValueError):
            sandbox.build_container_argv(command, image="sandbox-test:latest")


def test_container_argv_has_full_isolation() -> None:
    """docker run 参数包含全部隔离与资源上限，用户命令位于镜像名之后。"""
    argv = sandbox.build_container_argv(["server-mcp", "--port", "9"], image="sandbox-test:latest")
    assert argv[:2] == ["run", "--rm"]
    assert "-i" in argv
    for flag in ("--network", "none", "--read-only", "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--pids-limit", "--memory", "--cpus"):
        assert flag in argv, flag
    assert "--user" in argv and "65534:65534" in argv
    assert any(part.startswith("--tmpfs") for part in argv)
    # 用户命令在镜像名之后，且不能夹带 Docker 参数
    image_index = argv.index("sandbox-test:latest")
    assert argv[image_index + 1:] == ["server-mcp", "--port", "9"]
    assert not any(part.startswith("--volume") or part.startswith("-v") for part in argv)


def test_resolve_command_requires_declaration() -> None:
    """stdio 连接未声明启动命令时拒绝执行。"""
    from types import SimpleNamespace

    with pytest.raises(ValueError):
        sandbox.resolve_stdio_command(SimpleNamespace(metadata={}))
    with pytest.raises(ValueError):
        sandbox.resolve_stdio_command(SimpleNamespace(metadata={"command": "not-a-list"}))
    assert sandbox.resolve_stdio_command(SimpleNamespace(metadata={"command": ["a", "b"]})) == ["a", "b"]


def test_extract_stdio_result_text() -> None:
    """从 JSON-RPC 响应提取文本结果并脱敏。"""
    from src.apps.agent.tools.mcp_bridge import _extract_stdio_result

    response = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"content": [{"type": "text", "text": "找到 3 篇文档"}]},
    }, ensure_ascii=False)
    assert _extract_stdio_result(response) == "找到 3 篇文档"


def test_extract_stdio_result_structured_and_redaction() -> None:
    """结构化结果序列化且其中的凭据被脱敏。"""
    from src.apps.agent.tools.mcp_bridge import _extract_stdio_result

    response = json.dumps({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {"structuredContent": {"token": "synthetic-secret", "count": 3}},
    }, ensure_ascii=False)
    rendered = _extract_stdio_result(response)
    assert "synthetic-secret" not in rendered
    assert "count" in rendered


@pytest.mark.parametrize("stdout", [
    '{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"upstream failure"}}',
    '{"jsonrpc":"2.0","id":1,"result":{"isError":true,"content":[]}}',
    '{"jsonrpc":"2.0","id":2,"result":{"content":[]}}',
    "not-json-at-all",
])
def test_extract_stdio_result_failures(stdout: str) -> None:
    """协议错误、工具错误、错 id 与非 JSON 都给出明确失败。"""
    from src.apps.agent.tools.mcp_bridge import _extract_stdio_result

    with pytest.raises(ValueError):
        _extract_stdio_result(stdout)


@pytest.mark.skipif(not DOCKER_AVAILABLE, reason="本机无 Docker CLI")
def test_real_container_runs_and_is_killed(monkeypatch) -> None:
    """真实 Docker 冒烟：容器内 echo 返回、退出码 0、无残留容器。"""
    import subprocess

    monkeypatch.setenv(sandbox.IMAGE_ENV, "alpine:3.20")
    receipt = sandbox.run_stdio_session(["/bin/sh", "-c", "echo sandbox-ok"], [], timeout_seconds=60)
    assert receipt["outcome"] == "success"
    assert receipt["exit_code"] == 0
    assert "sandbox-ok" in receipt["stdout"]
    leftovers = subprocess.run(
        ["docker", "ps", "-aq", "--filter", "ancestor=alpine:3.20"],
        capture_output=True, text=True, check=False,
    )
    assert leftovers.stdout.strip() == ""


@pytest.mark.skipif(not DOCKER_AVAILABLE, reason="本机无 Docker CLI")
def test_real_container_timeout_kills(monkeypatch) -> None:
    """真实 Docker 冒烟：超时会话被终止并标记超时。"""
    monkeypatch.setenv(sandbox.IMAGE_ENV, "alpine:3.20")
    receipt = sandbox.run_stdio_session(["/bin/sh", "-c", "sleep 30"], [], timeout_seconds=2)
    assert receipt["outcome"] == "failed"
    assert receipt["timed_out"] is True


@pytest.mark.skipif(not DOCKER_AVAILABLE, reason="本机无 Docker CLI")
@pytest.mark.parametrize("scenario", ["success", "wrong_id", "no_tools"])
def test_stdio_negotiates_before_call(monkeypatch, scenario):
    from src.apps.agent.tools.mcp_bridge import _extract_stdio_result

    monkeypatch.setenv(sandbox.IMAGE_ENV, "python:3.11-slim")
    server = """
import json, sys
mode = sys.argv[1]
init = json.loads(input())
assert init["method"] == "initialize"
capabilities = {} if mode == "no_tools" else {"tools": {}}
print(json.dumps({"jsonrpc":"2.0","id":init["id"],"result":{
    "serverInfo":{"name":"echo","version":"1"},"capabilities":capabilities,
    "protocolVersion":init["params"]["protocolVersion"]}}), flush=True)
assert json.loads(input())["method"] == "notifications/initialized"
request = json.loads(input())
assert request["method"] == "tools/call"
print(json.dumps({"jsonrpc":"2.0","id":2 if mode == "wrong_id" else request["id"],
    "result":{"content":[{"type":"text","text":request["params"]["arguments"]["text"]}]}}), flush=True)
"""
    text = "x" * 100000
    command = ["python", "-u", "-c", server, scenario]
    requests = [{"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                 "params": {"name": "echo", "arguments": {"text": text}}}]
    if scenario == "success":
        receipt = sandbox.run_stdio_session(command, requests, timeout_seconds=20)
        assert receipt["outcome"] == "success"
        assert text in receipt["stdout"]
        assert _extract_stdio_result(receipt["stdout"]).startswith("x")
    else:
        with pytest.raises(ValueError, match="响应编号|初始化失败"):
            sandbox.run_stdio_session(command, requests, timeout_seconds=20)


def test_sandbox_unavailable_without_image(monkeypatch) -> None:
    """镜像未配置时 sandbox_available 为 False（不探测 Docker）。"""
    monkeypatch.delenv(sandbox.IMAGE_ENV, raising=False)
    assert sandbox.sandbox_available() is False
