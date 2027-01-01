"""MCP stdio 连接的独立沙箱执行。

设计约束（capabilities-plan「stdio 使用独立沙箱」）：

- **镜像由部署层固定**：只运行 `TENON_MCP_SANDBOX_IMAGE` 指定的
  宿主维护镜像，不接受用户指定镜像、不挂载用户目录、不传用户 Docker
  参数——用户可控的只有连接声明里的启动 argv。
- **隔离默认值**：非 root、只读根目录、丢弃全部 capabilities、禁止提权、
  无网络（stdio 服务的对外访问由 HTTP 传输链路承担，那条链有公网
  校验）；CPU/内存/PID/输出/时长全部有上限。
- **失败显式**：镜像未配置、Docker 不可用或容器启动失败都返回明确
  错误，绝不在面板宿主上直接起进程。
- **生命周期**：`docker run -i` 长驻承载 MCP stdio 协议（请求走
  stdin、响应走 stdout）；超时或异常时终止整个进程组并回收管道。
"""
from __future__ import annotations

import json
import os
import selectors
import secrets
import signal
import subprocess
import time
from collections.abc import Mapping
from datetime import datetime
from pathlib import Path
from threading import BoundedSemaphore

from src.util.logger import Log

#: 部署层配置的沙箱镜像环境变量。
IMAGE_ENV = "TENON_MCP_SANDBOX_IMAGE"

#: 单次沙箱会话的最大时长秒数。与工具声明的 timeout_seconds
#: （`mcp_bridge._CALL_TIMEOUT_SECONDS`）对齐：工具超时后线程池
#: 里的同步 handler 无法被中断，会话时长若远大于工具时长，容器会
#: 在无人等待的情况下继续占用宿主资源。
MAX_SESSION_SECONDS = 120

#: 容器内工作盘大小上限。
TMPFS_SIZE = "64m"

#: 容器 PID 上限。
PIDS_LIMIT = 128

#: 容器内存上限。
MEMORY_LIMIT = "512m"

#: 容器 CPU 上限（相对值）。
CPU_LIMIT = "1.0"

#: 同时运行的沙箱容器上限：多个并发 Agent 会话会同时经线程池进入
#: 本模块，宿主必须限制并发数（AGENTS.md 有界 executor 约束），
#: 否则一次模型风暴就能把宿主 Docker 与 pids 打满。
MAX_CONCURRENT_SESSIONS = 4

#: 并发闸门：拿不到槽位时明确失败，不让请求无限排队。
_SESSION_SLOTS = BoundedSemaphore(MAX_CONCURRENT_SESSIONS)


class SandboxUnavailableError(RuntimeError):
    """沙箱不可用（镜像未配置或 Docker 不可用）。"""


def sandbox_image() -> str:
    """读取部署层配置的沙箱镜像。

    Returns:
        str：镜像引用（``name:tag`` 或 digest）。

    Raises:
        SandboxUnavailableError: 未配置或配置为空。
    """
    image = str(os.environ.get(IMAGE_ENV) or "").strip()
    if not image:
        raise SandboxUnavailableError("部署环境未配置 MCP stdio 沙箱镜像")
    return _validated_image(image)


def _validated_image(image: str) -> str:
    if not image or image.startswith("-") or any(c.isspace() or c == "\x00" for c in image) or len(image) > 300:
        raise SandboxUnavailableError("MCP stdio 沙箱镜像配置无效")
    return image


def build_container_argv(command: list[str], *, image: str) -> list[str]:
    """构造带完整隔离参数的 `docker run` argv。

    Args:
        command: 连接声明里的启动 argv（容器内执行）；至少一段且每段非空。
        image: 部署层固定的沙箱镜像。

    Returns:
        list[str]：完整的 `docker run` 参数列表（不含 ``docker`` 本身）。

    Raises:
        ValueError: 启动 argv 不满足约束。
    """
    if not isinstance(command, list) or not command or len(command) > 32:
        raise ValueError("stdio 启动命令必须是非空且不超过 32 段的数组")
    if any(not isinstance(part, str) or not part or "\x00" in part or len(part) > 4096 for part in command):
        raise ValueError("stdio 启动命令包含非法参数")
    return [
        "run", "--rm", "-i",
        "--network", "none",
        "--read-only",
        "--tmpfs", f"/tmp:rw,noexec,nosuid,size={TMPFS_SIZE}",
        "--user", "65534:65534",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", str(PIDS_LIMIT),
        "--memory", MEMORY_LIMIT,
        "--cpus", CPU_LIMIT,
        "--stop-timeout", "5",
        _validated_image(image),
        *command,
    ]


def _exchange(process, requests: list[Mapping[str, object]], deadline: float, *, batch: bytes | None = None) -> dict[str, bytes]:
    from mcp_types.version import HANDSHAKE_PROTOCOL_VERSIONS, LATEST_HANDSHAKE_VERSION
    from src.apps.agent.services.mcp_transport import MAX_RESPONSE_BYTES

    def frame(payload: Mapping[str, object]) -> bytes:
        return (json.dumps(dict(payload), ensure_ascii=False, allow_nan=False) + "\n").encode()

    output = {"stdout": b"", "stderr": b""}
    pending = list(requests)
    cursors: set[str] = set()
    buffer = bytearray()
    outgoing = bytearray()
    initialized = False
    received = 0
    with selectors.DefaultSelector() as selector:
        for label, stream in (("stdout", process.stdout), ("stderr", process.stderr)):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, label)

        def send(payload: Mapping[str, object]) -> None:
            if not outgoing:
                selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
            outgoing.extend(frame(payload))

        if batch is not None:
            os.set_blocking(process.stdin.fileno(), False)
            selector.register(process.stdin, selectors.EVENT_WRITE, "stdin")
            outgoing.extend(batch)
        elif requests:
            os.set_blocking(process.stdin.fileno(), False)
            send({"jsonrpc": "2.0", "id": 0, "method": "initialize", "params": {
                "protocolVersion": LATEST_HANDSHAKE_VERSION, "capabilities": {},
                "clientInfo": {"name": "Tenon", "version": "1.0"},
            }})
        else:
            process.stdin.close()
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError
            for key, _ in selector.select(timeout=remaining):
                if key.data == "stdin":
                    del outgoing[:os.write(key.fd, outgoing)]
                    if not outgoing:
                        selector.unregister(key.fileobj)
                        if batch is not None:
                            process.stdin.close()
                    continue
                chunk = os.read(key.fd, 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    if key.data == "stdout" and pending:
                        raise ValueError("MCP 服务在返回结果前退出")
                    continue
                received += len(chunk)
                if batch is not None:
                    if received > 16 * 1024 * 1024:
                        raise ValueError("沙箱返回数据超过上限")
                    if key.data == "stdout":
                        buffer.extend(chunk)
                    else:
                        output["stderr"] = (output["stderr"] + chunk)[-16384:]
                    continue
                if received > MAX_RESPONSE_BYTES:
                    raise ValueError("MCP 响应过大")
                if key.data == "stderr" or not requests:
                    output[key.data] = (output[key.data] + chunk)[-16384:]
                    continue
                buffer.extend(chunk)
                frames = buffer.split(b"\n")
                buffer = frames.pop()
                for line in frames:
                    if not line.strip():
                        continue
                    message = json.loads(line)
                    if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
                        raise ValueError("MCP 响应格式无效")
                    if "method" in message:
                        if "id" in message:
                            reply = {"jsonrpc": "2.0", "id": message["id"]}
                            if message["method"] == "ping":
                                reply["result"] = {}
                            else:
                                reply["error"] = {"code": -32601, "message": "Method not found"}
                            send(reply)
                        continue
                    expected = pending[0]["id"] if initialized else 0
                    if outgoing or type(message.get("id")) is not type(expected) or message["id"] != expected:
                        raise ValueError("MCP 响应编号不匹配")
                    if not initialized:
                        result = message.get("result")
                        if ("error" in message or not isinstance(result, dict)
                                or result.get("protocolVersion") not in HANDSHAKE_PROTOCOL_VERSIONS
                                or not isinstance(result.get("capabilities"), dict)
                                or "tools" not in result["capabilities"]):
                            raise ValueError("MCP 服务初始化失败或未声明工具能力")
                        initialized = True
                        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
                    else:
                        output["stdout"] += bytes(line) + b"\n"
                        request = pending.pop(0)
                        if request["method"] == "tools/list" and isinstance(message.get("result"), dict):
                            cursor = message["result"].get("nextCursor")
                            if cursor is not None:
                                if not isinstance(cursor, str) or not cursor or cursor in cursors:
                                    raise ValueError("MCP 工具分页游标无效")
                                cursors.add(cursor)
                                pending.append({"jsonrpc": "2.0", "method": "tools/list",
                                                "id": expected + 1, "params": {"cursor": cursor}})
                        if not pending:
                            process.stdin.close()
                            return output
                    send(pending[0])
    if batch is not None:
        output["stdout"] = bytes(buffer)
    return output


def run_stdio_session(
    command: list[str],
    requests: list[Mapping[str, object]],
    *,
    timeout_seconds: int = MAX_SESSION_SECONDS,
) -> dict[str, object]:
    """在沙箱容器内执行一次 stdio MCP 会话。

    Args:
        command: 连接声明里的启动 argv。
        requests: 本次会话要发送的 JSON-RPC 请求列表（按序写 stdin）。
        timeout_seconds: 会话总时长上限。

    Returns:
        dict：退出码、stdout/stderr 尾部与超时标记；不把输出当完成确认。
    """
    return _run_container(command, requests, timeout_seconds=timeout_seconds)


def run_python_batch(batch: bytes) -> dict[str, object]:
    from importlib.resources import files

    program = files("src.apps.agent.services").joinpath("sandbox_program.py").read_text(encoding="utf-8")
    return _run_container(["python3", "-I", "-c", program], [], timeout_seconds=MAX_SESSION_SECONDS, batch=batch)


def run_render_batch(batch: bytes) -> dict[str, object]:
    image = os.environ.get("TENON_AGENT_RENDER_IMAGE", "tenon-agent-renderer:local").strip()
    return _run_container(
        ["python3", "-I", "/opt/render_program.py"], [], timeout_seconds=MAX_SESSION_SECONDS,
        batch=batch, image=_validated_image(image),
    )


def _run_container(command, requests, *, timeout_seconds, batch=None, image=None):
    if not _SESSION_SLOTS.acquire(blocking=False):
        raise SandboxUnavailableError("沙箱并发已达上限，请稍后重试")
    # 准备阶段（镜像校验、argv 构造、Popen）全部纳入 try：这几步失败
    # 时 finally 必须释放槽位，否则 docker 不可用会被误判成并发上限，
    # 且槽位永久泄漏把后续会话假性熔断。
    try:
        argv = ["docker", *build_container_argv(command, image=image or sandbox_image())]
        if batch is not None:
            argv[2:2] = ["--pull=never", "--workdir=/tmp", "--log-driver=none"]
        container_name = f"sm-mcp-{os.getpid()}-{secrets.randbits(64)}"
        argv[argv.index("run") + 1:argv.index("run") + 1] = ["--name", container_name]
        started = time.monotonic()
        deadline = started + max(1, int(timeout_seconds))
        process = subprocess.Popen(
            argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            start_new_session=True,
        )
    except BaseException:
        _SESSION_SLOTS.release()
        raise
    output: dict[str, bytes] = {"stdout": b"", "stderr": b""}
    timed_out = False
    answered = False
    try:
        output = _exchange(process, requests, deadline, batch=batch)
        answered = bool(requests)
        try:
            process.wait(timeout=min(1.0, max(0.0, deadline - time.monotonic())))
        except subprocess.TimeoutExpired:
            timed_out = not answered
    except TimeoutError:
        timed_out = True
    finally:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        # docker CLI 被杀后容器仍由 daemon 保留（孤儿化），必须按名字显式
        # 终止；--rm 只在容器正常退出时清理。
        try:
            subprocess.run(
                ["docker", "kill", container_name],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
        for pipe in (process.stdin, process.stdout, process.stderr):
            if pipe is not None:
                pipe.close()
        _SESSION_SLOTS.release()
    failed = timed_out or (not answered and process.returncode != 0)
    return {
        "outcome": "failed" if failed else "success",
        "exit_code": None if timed_out else process.returncode,
        "stdout": output["stdout"].decode("utf-8", errors="replace"),
        "stderr": output["stderr"].decode("utf-8", errors="replace"),
        "duration_ms": int((time.monotonic() - started) * 1000),
        "timed_out": timed_out,
        "retryable": False,
        **({"error": "沙箱会话超时"} if timed_out else {"error": "沙箱执行失败"} if failed else {}),
    }


def sandbox_available() -> bool:
    """沙箱是否可用（镜像已配置且 Docker CLI 可调用）。"""
    try:
        image = sandbox_image()
    except SandboxUnavailableError:
        return False
    try:
        probe = subprocess.run(
            ["docker", "image", "inspect", image],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return probe.returncode == 0


def resolve_stdio_command(server) -> list[str]:
    """从连接声明取出容器内启动 argv。

    Args:
        server: MCP 连接记录；``metadata.command`` 必须是字符串数组。

    Returns:
        list[str]：启动 argv。

    Raises:
        ValueError: 声明缺失或形状不符。
    """
    metadata = server.metadata if isinstance(server.metadata, dict) else {}
    command = metadata.get("command")
    if not isinstance(command, list) or not command:
        raise ValueError("stdio 连接必须声明启动命令")
    return [str(part) for part in command]


def config_path_hint() -> Path:
    """部署文档中提示的配置位置（仅用于错误信息）。"""
    return Path("/etc/tenon/mcp-sandbox.env")


#: 孤儿容器清扫的年龄阈值（秒）：会话上限（MAX_SESSION_SECONDS）的倍数，
#: 超过该年龄仍在运行的 ``sm-mcp-*`` 容器必然来自已消失的执行进程。
ORPHAN_CONTAINER_MAX_AGE_SECONDS = 600

#: 单轮清扫最多处理的容器数（docker ps 分页上限，防极端积压拖长调度轮）。
_SWEEP_MAX_CONTAINERS = 50


def _running_orphan_candidates() -> list[tuple[str, str]]:
    """枚举正在运行且属于本系统 MCP 沙箱前缀的容器 ``(名字, StartedAt)``。

    docker 不可用时返回空列表（清扫是尽力而为的收尾，不应让调度轮报错）。
    """
    try:
        listing = subprocess.run(
            ["docker", "ps", "--filter", "name=sm-mcp-", "--format", "{{.Names}}"],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=10, check=False,
        )
        if listing.returncode != 0:
            return []
        names = [
            text.strip()
            for text in listing.stdout.decode("utf-8", errors="replace").splitlines()
            if text.strip()
        ]
        if not names:
            return []
        # docker inspect 的模板上下文是单个容器对象：名字字段是 .Name（带
        # 前导斜杠），不是 docker ps 的 .Names 列名。
        fmt = "\t".join(["{{.Name}}", "{{.State.StartedAt}}"])
        inspected = subprocess.run(
            ["docker", "inspect", "--format", fmt, *names[:_SWEEP_MAX_CONTAINERS]],
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=15, check=False,
        )
        if inspected.returncode != 0:
            return []
        candidates: list[tuple[str, str]] = []
        for line in inspected.stdout.decode("utf-8", errors="replace").splitlines():
            parts = line.split("\t")
            if len(parts) != 2:
                continue
            name = parts[0].strip().lstrip("/")
            started_at = parts[1].strip()
            # 防御性双重守卫：inspect 返回的名单也必须命中沙箱前缀。
            if name.startswith("sm-mcp-"):
                candidates.append((name, started_at))
        return candidates
    except (OSError, subprocess.TimeoutExpired, ValueError):
        return []


def sweep_orphan_mcp_containers(
    *,
    max_age_seconds: int = ORPHAN_CONTAINER_MAX_AGE_SECONDS,
    now: float | None = None,
) -> int:
    """强制终止并删除超龄的孤儿 MCP 沙箱容器，返回清理数量。

    ``run_stdio_session`` 的 finally 会按名字 ``docker kill`` 自己的容器，
    但执行进程被 ``kill -9``（worker 崩溃 / OOM）时 finally 不会执行，
    容器由 daemon 保留成孤儿。本函数由调度器周期调用：枚举 ``sm-mcp-``
    前缀的运行容器，``State.StartedAt`` 早于年龄阈值的强制 ``rm -f``；
    新鲜容器（当前会话可能仍在跑）一律不动。

    docker 不可用 / 命令失败时静默返回 0，不影响调度主流程。
    """
    candidates = _running_orphan_candidates()
    if not candidates:
        return 0
    moment = time.time() if now is None else float(now)
    max_age = max(0, int(max_age_seconds))
    swept = 0
    for name, started_at in candidates:
        try:
            started_epoch = datetime.fromisoformat(started_at.replace("Z", "+00:00")).timestamp()
        except ValueError:
            # 无法解析启动时间的容器按孤儿处理（宁可错杀：该前缀容器没有
            # 长期运行的合法场景，会话上限只有 MAX_SESSION_SECONDS）。
            started_epoch = 0.0
        if moment - started_epoch < max_age:
            continue
        try:
            subprocess.run(
                ["docker", "rm", "-f", name],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15, check=False,
            )
            swept += 1
        except (OSError, subprocess.TimeoutExpired):
            continue
    if swept:
        Log.info(f"[MCP 沙箱] 清理孤儿容器 {swept} 个（前缀 sm-mcp-）")
    return swept


__all__ = [
    "IMAGE_ENV",
    "MAX_SESSION_SECONDS",
    "ORPHAN_CONTAINER_MAX_AGE_SECONDS",
    "SandboxUnavailableError",
    "build_container_argv",
    "config_path_hint",
    "resolve_stdio_command",
    "run_stdio_session",
    "sandbox_available",
    "sandbox_image",
    "sweep_orphan_mcp_containers",
]
