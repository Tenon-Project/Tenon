"""node_installer SSH 执行器的 asyncssh 文本模式契约测试。

asyncssh 默认 encoding='utf-8'（文本模式）：``process.stdin.write`` 只接受
str，写入 bytes 会抛 ``TypeError: utf_8_encode() argument 1 must be str, not
bytes``；``process.stdout.read`` 返回 str。这里用与真实 asyncssh 文本模式
同契约的假连接复现该行为，防止 sudo 密码经 stdin 传递的路径回退为编码 bytes。
"""
from __future__ import annotations

import asyncio
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest

try:
    import asyncssh
except ImportError:  # 无 asyncssh 的环境（本地开发）走 paramiko 回退路径，本组测试不适用
    asyncssh = None

from src.apps.node_manager.services.node_installer.contracts import InstallStepResult, TargetPlatform
from src.apps.node_manager.services.node_installer.ssh_executor import (
    SudoPasswordRequiredError,
    SshSession,
    ensure_root_elevation,
)

pytestmark = pytest.mark.skipif(
    asyncssh is None,
    reason="asyncssh 未安装（该环境走 paramiko 回退路径，本组测试针对 asyncssh 文本模式契约）",
)


class _FakeProcessStdin:
    """按真实 asyncssh 文本模式契约模拟 process.stdin（2.24.x 实测语义）。

    - ``write`` 是**同步方法**（返回 None），只接受 str，写 bytes 抛与真实
      文本模式一致的 ``TypeError``；误 ``await`` 会因返回 None 直接失败；
    - ``write_eof`` 是同步方法，只半关闭发送侧，通道保持可读远端输出与退出码；
    - ``close`` 的真实语义是 ``self._chan.close()``——**关闭整个通道**：
      此后收不到远端输出，``wait()`` 的 exit_status 为 None。
      误用 close 收尾会让错误的 sudo 密码被静默判为成功，测试必须能暴露它。
    """

    def __init__(self, process: "_FakeProcess") -> None:
        """初始化假 stdin 并记录所属假进程。"""
        self._process = process
        self.written: list[str] = []
        self.eof_sent = False
        self.closed = False

    def write(self, data: object) -> None:
        """同步写入文本；写入 bytes 时抛与真实文本模式一致的 ``TypeError``。"""
        if isinstance(data, bytes):
            raise TypeError("utf_8_encode() argument 1 must be str, not bytes")
        self.written.append(data)  # type: ignore[arg-type]

    def write_eof(self) -> None:
        """标记已发送 EOF（仅半关闭发送侧）。"""
        self.eof_sent = True

    def close(self) -> None:
        """关闭整个通道并标记所属进程被提前关闭。"""
        self.closed = True
        self._process.channel_closed_early = True


class _FakeProcessStdout:
    """模拟 asyncssh 文本模式 stdout：首次 read 返回数据，之后返回空串。"""

    def __init__(self, data: str | bytes, process: "_FakeProcess") -> None:
        """以数据与所属假进程初始化假 stdout。"""
        self._data = data
        self._process = process
        self._drained = False

    async def read(self, size: int | None = None) -> str | bytes:
        """首次读取返回数据；通道被提前关闭或已读完时返回空串。"""
        if self._process.channel_closed_early:
            return b"" if isinstance(self._data, bytes) else ""
        if self._drained:
            return b"" if isinstance(self._data, bytes) else ""
        self._drained = True
        return self._data


class _FakeProcess:
    """模拟 asyncssh 进程契约的假进程（stdin/stdout/wait 语义）。"""

    def __init__(self, stdout: str | bytes, exit_status: int) -> None:
        """以给定的 stdout 数据与退出码初始化假进程。"""
        self.channel_closed_early = False
        self.stdin = _FakeProcessStdin(self)
        self.stdout = _FakeProcessStdout(stdout, self)
        self._exit_status = exit_status
        self.waited = False

    async def wait(self) -> SimpleNamespace:
        """返回假等待结果；通道被提前关闭时退出码为 None。"""
        self.waited = True
        # 真实 asyncssh：客户端先关整个通道时收不到远端 exit-status
        exit_status = None if self.channel_closed_early else self._exit_status
        return SimpleNamespace(exit_status=exit_status)


class _FakeProcessContext:
    """包装假进程的异步上下文管理器。"""

    def __init__(self, process: _FakeProcess) -> None:
        """持有待进入的假进程。"""
        self._process = process

    async def __aenter__(self) -> _FakeProcess:
        """进入时返回假进程。"""
        return self._process

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> bool:
        """退出时不吞异常。"""
        return False


Dispatch = Callable[[str], tuple[str | bytes, int]]


class _FakeAsyncsshConn:
    """按命令分发的假 asyncssh 连接，记录 create_process 的命令与参数。"""

    def __init__(self, dispatch: Dispatch | None = None) -> None:
        """以命令分发函数初始化假连接；缺省分发返回空输出与退出码 0。"""
        self.dispatch: Dispatch = dispatch or (lambda command: ("", 0))
        self.commands: list[str] = []
        self.create_kwargs: list[dict[str, Any]] = []
        self.processes: list[_FakeProcess] = []

    def create_process(self, command: str, **kwargs: Any) -> _FakeProcessContext:
        """记录命令与参数，按分发结果创建假进程并返回其上下文。"""
        self.commands.append(command)
        self.create_kwargs.append(dict(kwargs))
        stdout, exit_status = self.dispatch(command)
        process = _FakeProcess(stdout, exit_status)
        self.processes.append(process)
        return _FakeProcessContext(process)

    async def run(self, command: str, *, check: bool = False, timeout: int | None = None) -> SimpleNamespace:
        """模拟 asyncssh 文本模式的 conn.run：stdout 为 str。"""
        self.commands.append(command)
        stdout, exit_status = self.dispatch(command)
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", "replace")
        return SimpleNamespace(stdout=stdout, stderr="", exit_status=exit_status)


@pytest.mark.asyncio
async def test_run_stdin_writes_text_to_stdin_and_returns_str_output() -> None:
    """验证 run_stdin 以文本写密码入 stdin、返回 str 输出且日志不泄漏密码。"""
    conn = _FakeAsyncsshConn(lambda command: ("ok\n", 0))
    session = SshSession(conn)

    result = await session.run_stdin("privilege_check_sudo_password", "sudo -S -p '' true", "p@ssword")

    assert result.success is True
    assert result.log == "ok\n"
    assert "p@ssword" not in result.log
    assert conn.commands == ["sudo -S -p '' true"]
    kwargs = conn.create_kwargs[0]
    assert kwargs["stdin"] == asyncssh.PIPE
    assert kwargs["errors"] == "replace"
    process = conn.processes[0]
    assert process.stdin.written == ["p@ssword\n"]
    assert process.stdin.eof_sent is True
    assert process.stdin.closed is False
    assert process.waited is True


@pytest.mark.asyncio
async def test_run_stdin_decodes_bytes_stdout_when_transport_returns_bytes() -> None:
    """验证传输层返回 bytes 输出时被解码为文本。"""
    conn = _FakeAsyncsshConn(lambda command: (b"ok\r\n", 0))
    session = SshSession(conn)

    result = await session.run_stdin("step", "cmd", "pw")

    assert result.success is True
    assert "ok" in result.log


@pytest.mark.asyncio
async def test_run_stdin_check_raises_and_redacts_secrets_on_failure() -> None:
    """验证 check=True 失败时抛异常，且异常与日志均对敏感信息脱敏。"""
    conn = _FakeAsyncsshConn(lambda command: ("denied\npassword = hunter2", 1))
    session = SshSession(conn)

    with pytest.raises(RuntimeError) as excinfo:
        await session.run_stdin("step", "cmd", "pw", check=True)

    assert "denied" in str(excinfo.value)
    assert "hunter2" not in str(excinfo.value)

    loose = await SshSession(_FakeAsyncsshConn(lambda command: ("denied\npassword = hunter2", 1))).run_stdin(
        "step", "cmd", "pw"
    )
    assert loose.success is False
    assert "hunter2" not in loose.log
    assert "***" in loose.log


@pytest.mark.asyncio
async def test_ensure_root_elevation_feeds_sudo_password_only_through_stdin() -> None:
    """验证 sudo 提权仅经 stdin 传递密码，命令行不出现密码。"""

    def dispatch(command: str) -> tuple[str | bytes, int]:
        """假分发：非 root、``sudo -n true`` 失败、其余命令成功。"""
        if command == "id -u":
            return ("1000\n", 0)
        if command == "sudo -n true":
            return ("", 1)
        return ("", 0)

    conn = _FakeAsyncsshConn(dispatch)
    session = SshSession(conn)

    await ensure_root_elevation(session, TargetPlatform(os_name="linux", arch="x86_64"), "ubuntu", sudo_password="s3cret")

    assert session.elevated is True
    assert session.sudo_password == "s3cret"
    assert conn.commands == ["id -u", "sudo -n true", "sudo -S -p '' true"]
    for command in conn.commands:
        assert "s3cret" not in command
    assert conn.processes[-1].stdin.written == ["s3cret\n"]


@pytest.mark.asyncio
async def test_ensure_root_elevation_raises_when_sudo_password_rejected() -> None:
    """验证 sudo 密码被拒绝时抛 ``SudoPasswordRequiredError``。"""

    def dispatch(command: str) -> tuple[str | bytes, int]:
        """假分发：非 root 且其余命令一律失败。"""
        if command == "id -u":
            return ("1000\n", 0)
        return ("", 1)

    session = SshSession(_FakeAsyncsshConn(dispatch))

    with pytest.raises(SudoPasswordRequiredError):
        await ensure_root_elevation(session, TargetPlatform(os_name="linux", arch="x86_64"), "ubuntu", sudo_password="wrong")


@pytest.mark.asyncio
async def test_ensure_root_elevation_without_password_does_not_probe_sudo_s() -> None:
    """验证未提供 sudo 密码时不探测 ``sudo -S`` 并抛 ``SudoPasswordRequiredError``。"""
    conn = _FakeAsyncsshConn(
        lambda command: (("1000\n", 0) if command == "id -u" else ("", 1))
    )
    session = SshSession(conn)

    with pytest.raises(SudoPasswordRequiredError):
        await ensure_root_elevation(session, TargetPlatform(os_name="linux", arch="x86_64"), "ubuntu")

    assert conn.commands == ["id -u", "sudo -n true"]
    assert session.elevated is False


@pytest.mark.asyncio
async def test_ensure_root_elevation_returns_immediately_for_root() -> None:
    """验证已是 root 时立即返回，不做 sudo 探测。"""
    conn = _FakeAsyncsshConn(lambda command: ("0\n", 0))
    session = SshSession(conn)

    await ensure_root_elevation(session, TargetPlatform(os_name="linux", arch="x86_64"), "root")

    assert conn.commands == ["id -u"]
    assert session.elevated is False
    assert session.sudo_password is None


@pytest.mark.asyncio
async def test_run_routes_elevated_sudo_password_commands_through_stdin() -> None:
    """验证提权状态下 run 以 ``sudo -S`` 包裹命令并经 stdin 传密码。"""
    conn = _FakeAsyncsshConn(lambda command: ("done\n", 0))
    session = SshSession(conn)
    session.elevated = True
    session.sudo_password = "pw123"

    result = await session.run("apt_install", "apt-get update")

    assert result.success is True
    assert conn.commands == ["sudo -S -p '' sh -c 'exec </dev/null; apt-get update'"]
    assert conn.processes[0].stdin.written == ["pw123\n"]
    assert "pw123" not in conn.commands[0]


@pytest.mark.asyncio
async def test_run_wraps_compound_shell_commands_for_sudo_execution() -> None:
    """if/then/fi、&& 与管道等复合命令经 sh -c 包裹后，不会触发 bash `then` 语法错误。"""
    import subprocess

    conn = _FakeAsyncsshConn(lambda command: ("stopped\n", 0))
    session = SshSession(conn)
    session.elevated = True
    session.sudo_password = "pw123"
    stop_cmd = (
        "if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then "
        "systemctl stop node-client 2>/dev/null || true; "
        "elif command -v rc-service >/dev/null 2>&1; then "
        "rc-service node-client stop 2>/dev/null || true; "
        "fi"
    )

    result = await session.run("stop_existing_service", stop_cmd)

    assert result.success is True
    wrapped = conn.commands[0]
    assert wrapped.startswith("sudo -S -p '' sh -c ")
    assert "pw123" not in wrapped
    # 用本机 bash -n 真实解析去掉 sudo 前缀后的命令语法，验证不会再报 syntax error near unexpected token `then'
    check = subprocess.run(["bash", "-n", "-c", wrapped], capture_output=True, text=True, check=False)
    assert check.returncode == 0, check.stderr


@pytest.mark.asyncio
async def test_run_without_elevation_uses_plain_connection_run() -> None:
    """验证未提权时 run 直接走 ``conn.run``，不做 sudo 包裹。"""
    conn = _FakePlainRunConn(("plain", 0))
    session = SshSession(conn)

    result = await session.run("plain_step", "uptime")

    assert result.success is True
    assert conn.commands == ["uptime"]
    assert result.log == "plain"


class _FakePlainRunConn:
    """非提权路径直接走 conn.run 的假连接。"""

    def __init__(self, result: tuple[str, int]) -> None:
        """以固定返回结果初始化。"""
        self._result = result
        self.commands: list[str] = []

    async def run(self, command: str, *, check: bool = False, timeout: int | None = None) -> SimpleNamespace:
        """模拟 ``conn.run`` 并记录执行的命令。"""
        self.commands.append(command)
        output, status = self._result
        return SimpleNamespace(stdout=output, stderr="", exit_status=status)


@pytest.mark.asyncio
async def test_stream_script_writes_text_stdin_and_hides_private_key_block() -> None:
    """验证流式安装脚本经 stdin 写 sudo 密码，且输出隐藏私钥块与敏感行。"""
    script_output = (
        "line one\n"
        "password = topsecret\n"
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        "secretkeymaterial\n"
        "-----END OPENSSH PRIVATE KEY-----\n"
        "line two\n"
    )
    conn = _FakeAsyncsshConn(lambda command: (script_output, 0))
    session = SshSession(conn)
    session.elevated = True
    session.sudo_password = "pw"
    emitted: list[str] = []

    async def collect(result: InstallStepResult) -> None:
        """收集每次输出的日志文本。"""
        emitted.append(result.log)

    session.on_output = collect
    result = await session.run("run_install_script", "bash -c install.sh")

    assert result.success is True
    assert "安装脚本已完成" in result.log
    assert conn.create_kwargs[0].get("stdin") == asyncssh.PIPE
    assert conn.processes[0].stdin.written == ["pw\n"]
    joined = "".join(emitted)
    assert "line one" in joined
    assert "line two" in joined
    assert "topsecret" not in joined
    assert "secretkeymaterial" not in joined
    assert "BEGIN OPENSSH PRIVATE KEY" not in joined


@pytest.mark.asyncio
async def test_stream_script_without_sudo_password_opens_no_stdin_pipe() -> None:
    """验证无 sudo 密码时流式脚本不打开 stdin 管道。"""
    conn = _FakeAsyncsshConn(lambda command: ("ok\n", 0))
    session = SshSession(conn)
    emitted: list[InstallStepResult] = []

    async def collect(result: InstallStepResult) -> None:
        """收集每次输出的完整结果对象。"""
        emitted.append(result)

    session.on_output = collect
    result = await session.run("run_install_script", "bash -c install.sh")

    assert result.success is True
    assert "stdin" not in conn.create_kwargs[0]
    assert conn.processes[0].stdin.written == []


@pytest.mark.asyncio
async def test_stream_script_reports_non_zero_exit() -> None:
    """验证流式脚本在非零退出码时报告失败并包含退出码。"""
    conn = _FakeAsyncsshConn(lambda command: ("boom\n", 7))
    session = SshSession(conn)
    emitted: list[InstallStepResult] = []

    async def collect(result: InstallStepResult) -> None:
        """收集每次输出的完整结果对象。"""
        emitted.append(result)

    session.on_output = collect
    result = await session.run("run_install_script", "bash -c install.sh")

    assert result.success is False
    assert "退出码 7" in result.log


@pytest.mark.asyncio
async def test_run_stdin_timeout_is_enforced() -> None:
    """验证 run_stdin 超时后抛 ``asyncio.TimeoutError``。"""

    class _SlowStdout(_FakeProcessStdout):
        """慢速 stdout：读取前先等待 0.5 秒。"""

        def __init__(self, data: str | bytes, process: _FakeProcess) -> None:
            """以父类逻辑初始化慢速 stdout。"""
            super().__init__(data, process)

        async def read(self, size: int | None = None) -> str | bytes:
            """先等待 0.5 秒再返回父类读取结果。"""
            await asyncio.sleep(0.5)
            return await super().read(size)

    class _SlowProcess(_FakeProcess):
        """慢速进程：使用慢速 stdout。"""

        def __init__(self, stdout: str | bytes, exit_status: int) -> None:
            """初始化慢速进程并替换为慢速 stdout。"""
            super().__init__(stdout, exit_status)
            self.stdout = _SlowStdout(stdout, self)

    class _SlowConn(_FakeAsyncsshConn):
        """慢速连接：create_process 恒返回慢速进程。"""

        def create_process(self, command: str, **kwargs: Any) -> _FakeProcessContext:
            """记录命令与参数并返回慢速进程上下文。"""
            self.commands.append(command)
            self.create_kwargs.append(dict(kwargs))
            return _FakeProcessContext(_SlowProcess("ok\n", 0))

    session = SshSession(_SlowConn())

    with pytest.raises(asyncio.TimeoutError):
        await session.run_stdin("step", "cmd", "pw", timeout=0.05)
