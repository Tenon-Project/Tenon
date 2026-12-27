"""节点安装 SSH 执行器的真实 asyncssh 端到端回归测试。

同目录 ``test_node_installer_ssh_executor.py`` 用假连接覆盖契约形状；本测试用
asyncssh 自身在进程内起一个真实 SSH 服务器（真实密钥交换、真实通道、真实
``SSHWriter``），驱动生产路径 ``SshExecutor.connect`` → ``detect_target_platform``
→ ``ensure_root_elevation``，覆盖假连接无法暴露的两类真实契约错误：

- ``SSHWriter.write`` 是同步方法，误 ``await`` 会抛
  ``object NoneType can't be used in 'await' expression``（生产安装任务
  「正在检查安装权限」步曾因此崩溃）；
- ``SSHWriter.close()`` 的语义是关闭**整个通道**而非半关闭发送侧；用它收尾
  stdin 会让 ``wait()`` 收不到远端退出码（exit_status 为 None），错误的
  sudo 密码会被静默判为提权成功。正确收尾是 ``write_eof()``。

测试中的口令均为夹具值，不出现在命令行或日志断言之外。
"""
from __future__ import annotations

import asyncio

import pytest

try:
    import asyncssh
except ImportError:  # 无 asyncssh 的环境走 paramiko 回退路径，本组测试不适用
    asyncssh = None

import src.apps.node_manager.services.node_installer.ssh_executor as ssh_executor
from src.apps.node_manager.services.node_installer.contracts import PlainSshCredential
from src.apps.node_manager.services.node_installer.ssh_executor import (
    SudoPasswordRequiredError,
    detect_target_platform,
    ensure_root_elevation,
)

pytestmark = pytest.mark.skipif(
    asyncssh is None,
    reason="asyncssh 未安装（该环境走 paramiko 回退路径，本组测试针对真实 asyncssh 客户端契约）",
)

_USERNAME = "tester"
_LOGIN_PASSWORD = "loginpw"
_SUDO_PASSWORD = "s3cret"
# 会经 stdin 消费输入的命令；其余命令立即应答（客户端 conn.run 不带 stdin，不会发 EOF）
_NEEDS_STDIN = {"sudo -S -p '' true"}


def _dispatch(command: str, stdin_text: str) -> tuple[str, int]:
    """模拟目标主机的命令执行结果，按命令分派。"""
    if command == "uname -s":
        return "Linux\n", 0
    if command == "uname -m":
        return "x86_64\n", 0
    if command == "id -u":
        return "1000\n", 0
    if command == "sudo -n true":
        return "", 1
    if command == "sudo -S -p '' true":
        if stdin_text == _SUDO_PASSWORD + "\n":
            return "", 0
        return "sudo: incorrect password password\n", 1
    return "", 127


if asyncssh is not None:

    class _FakeSshSession(asyncssh.session.SSHServerSession):
        """按 exec 命令应答的服务器会话；记录收到的命令与 stdin 文本。"""

        def __init__(self, record: dict[str, object]) -> None:
            """保存命令记录容器并初始化通道占位。"""
            self._record = record
            self._chan: object | None = None

        def connection_made(self, chan: object) -> None:
            """保存服务器通道引用，供后续写输出与退出。"""
            self._chan = chan

        def exec_requested(self, command: str) -> bool:
            """记录收到的 exec 命令并异步启动应答任务。"""
            self._command = command
            self._stdin_parts: list[str] = []
            self._eof = asyncio.Event()
            asyncio.get_running_loop().create_task(self._run())
            return True

        async def _run(self) -> None:
            """按命令分派应答：需要 stdin 的命令等待 EOF 后回传输出与退出码。"""
            assert self._chan is not None
            if self._command in _NEEDS_STDIN:
                await self._eof.wait()
            output, status = _dispatch(self._command, "".join(self._stdin_parts))
            self._record["commands"].append(self._command)  # type: ignore[index]
            if self._command in _NEEDS_STDIN:
                self._record["sudo_stdin"] = "".join(self._stdin_parts)
            if output:
                self._chan.write(output)  # 服务器通道同为 utf-8 文本模式，只接受 str
            self._chan.exit(status)

        def data_received(self, data: object, datatype: object) -> None:
            """收集客户端经 stdin 发送的文本片段。"""
            if isinstance(data, bytes):
                data = data.decode("utf-8", "replace")
            self._stdin_parts.append(data)  # type: ignore[arg-type]

        def eof_received(self) -> bool:
            """stdin 半关闭时置位事件，唤醒等待 EOF 的应答任务。"""
            self._eof.set()
            return True

    class _FakeSshServer(asyncssh.connection.SSHServer):
        """只接受固定口令的密码认证，会话按 ``_FakeSshSession`` 应答。"""

        def __init__(self, record: dict[str, object]) -> None:
            """保存命令记录容器，供会话共享。"""
            self._record = record

        def begin_auth(self, username: str) -> bool:
            """始终启用认证流程。"""
            return True

        def password_auth_supported(self) -> bool:
            """声明支持密码认证。"""
            return True

        def validate_password(self, username: str, password: str) -> bool:
            """仅当用户名与口令匹配夹具值时通过认证。"""
            return (username, password) == (_USERNAME, _LOGIN_PASSWORD)

        def session_requested(self) -> _FakeSshSession:
            """为每个会话请求创建假服务器会话。"""
            return _FakeSshSession(self._record)
else:  # 无 asyncssh 环境占位，保证模块可导入（测试整体 skip）
    _FakeSshServer = None  # type: ignore[assignment]


class _RealSshStack:
    """进程内真实 asyncssh SSH 服务器（127.0.0.1 随机端口）。"""

    def __init__(self) -> None:
        """初始化命令记录容器与监听器占位。"""
        self.record: dict[str, object] = {"commands": []}
        self._acceptor: asyncssh.SSHAcceptor | None = None

    async def start(self) -> int:
        """生成主机密钥并在本机随机端口启动 SSH 服务器。

        Returns:
            实际监听的端口号。
        """
        key = asyncssh.generate_private_key("ssh-ed25519")
        self._acceptor = await asyncssh.listen(
            "127.0.0.1",
            0,
            server_host_keys=key,
            server_factory=lambda: _FakeSshServer(self.record),
            line_editor=False,
        )
        return self._acceptor.get_port()

    async def stop(self) -> None:
        """关闭监听器并短暂等待资源释放。"""
        if self._acceptor is not None:
            self._acceptor.close()
            self._acceptor = None
        await asyncio.sleep(0.05)


def _credential(port: int) -> PlainSshCredential:
    """构造指向本机测试服务器的密码认证凭据。

    Args:
        port: 测试服务器监听端口。

    Returns:
        含固定夹具用户名与口令的明文凭据。
    """
    return PlainSshCredential(
        host="127.0.0.1",
        port=port,
        username=_USERNAME,
        auth_method=1,
        password=_LOGIN_PASSWORD,
        private_key="",
        passphrase="",
        host_key_sha256="",
    )


@pytest.mark.asyncio
async def test_real_stack_elevation_feeds_sudo_password_over_real_ssh_stdin() -> None:
    """生产路径全链：连接→识别平台→sudo 密码经 stdin 提权，退出码真实送达客户端。"""
    stack = _RealSshStack()
    port = await stack.start()
    try:
        executor = ssh_executor.SshExecutor()
        session = await executor.connect(_credential(port), allow_unknown_host=True)
        platform = await detect_target_platform(session)
        assert (platform.os_name, platform.arch) == ("linux", "x86_64")

        await ensure_root_elevation(session, platform, _USERNAME, sudo_password=_SUDO_PASSWORD)

        assert session.elevated is True
        assert session.sudo_password == _SUDO_PASSWORD
        commands = stack.record["commands"]  # type: ignore[index]
        assert commands == ["uname -s", "uname -m", "id -u", "sudo -n true", "sudo -S -p '' true"]
        # 密码必须真实到达远端 stdin（write_eof 半关闭后远端仍可读完整输入）
        assert stack.record["sudo_stdin"] == _SUDO_PASSWORD + "\n"  # type: ignore[index]
        for command in commands:
            assert _SUDO_PASSWORD not in command
        await session.close()
    finally:
        await stack.stop()


@pytest.mark.asyncio
async def test_real_stack_wrong_sudo_password_is_rejected_with_real_exit_status() -> None:
    """错误 sudo 密码必须因真实退出码 1 被拒绝（close 整个通道会丢掉退出码导致静默成功）。"""
    stack = _RealSshStack()
    port = await stack.start()
    try:
        executor = ssh_executor.SshExecutor()
        session = await executor.connect(_credential(port), allow_unknown_host=True)
        platform = await detect_target_platform(session)

        with pytest.raises(SudoPasswordRequiredError):
            await ensure_root_elevation(session, platform, _USERNAME, sudo_password="wrong")

        assert session.elevated is False
        assert stack.record["sudo_stdin"] == "wrong\n"  # type: ignore[index]
        await session.close()
    finally:
        await stack.stop()
