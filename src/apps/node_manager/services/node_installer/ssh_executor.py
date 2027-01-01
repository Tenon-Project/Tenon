"""节点 SSH 安装执行器：连接管理、远程命令执行、提权探测与日志脱敏。

基于 asyncssh（缺失时回退 paramiko）向目标节点执行安装命令，支持密码/私钥
认证、主机指纹固定、sudo 提权探测与密码经 stdin 传递，并对远端输出统一脱敏。
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import re
import shlex
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from types import SimpleNamespace

from src.apps.node_manager.models import NodeSshCredential
from src.apps.node_manager.services.node_installer.contracts import InstallStepResult, PlainSshCredential, TargetPlatform

try:
    import asyncssh  # type: ignore
except ImportError:
    def _missing(*args, **kwargs):
        """asyncssh 未安装时的占位实现，调用任何接口都抛出 RuntimeError。"""
        raise RuntimeError("asyncssh 未安装")

    asyncssh = SimpleNamespace(connect=_missing, import_private_key=_missing)


TOKEN_LINE_RE = re.compile(r'(client_token\s*=\s*")[^"]*(")', re.IGNORECASE)
SECRET_LINE_RE = re.compile(r'((?:password|passphrase)\s*=\s*")[^"]*(")', re.IGNORECASE)
SECRET_KV_RE = re.compile(r"((?:password|passphrase)\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s&;,]+)", re.IGNORECASE)
PRESIGNED_QUERY_RE = re.compile(r"([?&](?:X-Amz-[^=\s&]+|AWSAccessKeyId|Signature|Expires|X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token)=[^&\s]+)")

SUDO_ELEVATE_PREFIX = "sudo -n "
SUDO_PASSWORD_PREFIX = "sudo -S -p '' "


class SudoPasswordRequiredError(RuntimeError):
    """需要用户提供 sudo 密码才能完成提权安装。

    免密 sudo（``sudo -n``）不可用、提供的 sudo 密码被拒绝、或当前为密钥登录
    无密码可自动尝试时抛出，由安装服务把任务转入等待用户输入 sudo 密码的状态。
    """


def redact_remote_log(text: str) -> str:
    """对远端命令输出做敏感信息脱敏。

    掩码 client_token、password/passphrase 赋值、S3 预签名 URL 查询参数等
    敏感内容，避免凭据落入任务日志。

    Args:
        text: 原始远端输出文本。

    Returns:
        脱敏后的文本。
    """
    redacted = TOKEN_LINE_RE.sub(r"\1***\2", str(text or ""))
    redacted = SECRET_LINE_RE.sub(r"\1***\2", redacted)
    redacted = SECRET_KV_RE.sub(r"\1***", redacted)
    return PRESIGNED_QUERY_RE.sub(lambda match: match.group(0).split("=")[0] + "=***", redacted)


def _matches_host_key(expected: str, public_data: bytes) -> bool:
    """判断远端主机公钥是否与期望指纹匹配。

    Args:
        expected: 期望的指纹，支持 SHA256:base64 与裸十六进制两种形式。
        public_data: 远端主机公钥原始字节。

    Returns:
        指纹一致返回 True，否则 False。
    """
    digest = hashlib.sha256(public_data).digest()
    fingerprint = "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")
    return hmac.compare_digest(expected.encode(), fingerprint.encode()) or hmac.compare_digest(
        expected.lower().encode(), digest.hex().encode()
    )


def build_connect_kwargs(credential: PlainSshCredential, *, allow_unknown_host: bool = False, login_timeout: int = 20) -> dict:
    """根据 SSH 凭据构建 asyncssh 连接参数字典。

    Args:
        credential: 明文凭据（主机、端口、用户名、密码或私钥）。
        allow_unknown_host: 为 True 时不校验已知主机；配置了主机指纹固定时忽略。
        login_timeout: 登录超时秒数。

    Returns:
        可直接展开传给 ``asyncssh.connect`` 的参数字典；配置主机指纹时附带
        指纹校验客户端工厂。
    """
    target = {
        "host": credential.host,
        "port": int(credential.port or 22),
        "username": credential.username,
        "login_timeout": login_timeout,
        "known_hosts": None if allow_unknown_host else (),
    }
    if credential.auth_method == int(NodeSshCredential.AuthMethod.PASSWORD):
        target["password"] = credential.password
    else:
        target.update(agent_path=None, preferred_auth="publickey", config=None)
        target["client_keys"] = [asyncssh.import_private_key(credential.private_key, passphrase=credential.passphrase or None)]
    if credential.host_key_sha256:
        class PinnedClient(asyncssh.SSHClient):
            """按固定主机指纹校验远端公钥的 SSH 客户端。"""

            def validate_host_public_key(self, host, addr, port, key):
                """校验远端主机公钥指纹是否与凭据固定值一致。"""
                return _matches_host_key(credential.host_key_sha256, key.public_data)

        target["known_hosts"] = ((), (), ())
        target["client_factory"] = PinnedClient
    return target


def normalize_remote_os(value: str) -> str:
    """把远端系统标识归一化为 windows / linux。

    Args:
        value: 远端 ``uname -s`` 或等价输出。

    Returns:
        归一化后的系统名。

    Raises:
        ValueError: 系统标识无法识别时抛出。
    """
    text = str(value or "").strip().lower()
    if text.startswith(("win", "mingw", "msys", "cygwin")):
        return "windows"
    if text.startswith("linux"):
        return "linux"
    raise ValueError(f"不支持的远端系统: {value}")


def normalize_remote_arch(value: str) -> str:
    """把远端 CPU 架构标识归一化为 x86_64 / aarch64 / loongarch64。

    Args:
        value: 远端 ``uname -m`` 或 ``PROCESSOR_ARCHITECTURE`` 输出。

    Returns:
        归一化后的架构名。

    Raises:
        ValueError: 架构标识无法识别时抛出。
    """
    text = str(value or "").strip().lower()
    mapping = {
        "amd64": "x86_64",
        "x86_64": "x86_64",
        "x86": "x86_64",
        "arm64": "aarch64",
        "aarch64": "aarch64",
        "loongarch": "loongarch64",
        "loongarch64": "loongarch64",
    }
    if text in mapping:
        return mapping[text]
    if text.startswith("loongarch"):
        return "loongarch64"
    raise ValueError(f"不支持的远端架构: {value}")


def _first_non_empty_line(text: str) -> str:
    """返回文本中第一个非空行的去空白内容，全空时返回空字符串。"""
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


async def detect_target_platform(session: "SshSession") -> TargetPlatform:
    """探测远端目标平台（系统与架构），先试 Linux 再试 Windows。

    Args:
        session: 已建立的 SSH 会话。

    Returns:
        归一化后的目标平台描述。

    Raises:
        RuntimeError: 两种探测方式均失败、无法识别目标系统时抛出。
    """
    linux_probe = await session.run("detect_os", "uname -s", timeout=10)
    if linux_probe.success:
        arch_probe = await session.run("detect_arch", "uname -m", timeout=10)
        os_name = normalize_remote_os(_first_non_empty_line(linux_probe.log))
        arch = normalize_remote_arch(_first_non_empty_line(arch_probe.log))
        return TargetPlatform(os_name=os_name, arch=arch)
    windows_probe = await session.run(
        "detect_windows",
        'powershell -NoProfile -Command "$PSVersionTable.PSVersion; $env:PROCESSOR_ARCHITECTURE"',
        timeout=10,
    )
    if windows_probe.success:
        lines = [line.strip() for line in windows_probe.log.splitlines() if line.strip()]
        arch_text = lines[-1] if lines else "amd64"
        return TargetPlatform(os_name="windows", arch=normalize_remote_arch(arch_text))
    raise RuntimeError("无法识别目标系统")


_WINDOWS_ADMIN_PROBE = (
    "powershell -NoProfile -Command \"if (-not ([Security.Principal.WindowsPrincipal]"
    "[Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole("
    "[Security.Principal.WindowsBuiltInRole]::Administrator)) { exit 1 }\""
)


async def ensure_root_elevation(session: "SshSession", platform: TargetPlatform, username: str, *, sudo_password: str | None = None) -> None:
    """探测远端 root / 管理员权限，供自动提权安装使用。

    Linux 非 root 用户按以下顺序提权：root 直接通过；免密 sudo（``sudo -n true``）
    探测通过则后续命令用 ``sudo -n``；否则若提供 ``sudo_password``，经 ``sudo -S``
    （密码只走 stdin）再试；仍不可用则抛 :class:`SudoPasswordRequiredError`，由安装
    服务转入等待用户输入 sudo 密码的状态。Windows 只校验管理员组成员身份，不支持
    自动提权。权限不满足时抛出明确错误让任务快速失败，避免安装到一半因权限不足
    留下半成品。
    """
    if platform.is_windows:
        probe = await session.run("privilege_check_admin", _WINDOWS_ADMIN_PROBE, timeout=15)
        if not probe.success:
            raise RuntimeError(
                f"Windows 节点 SSH 用户 '{username}' 不是管理员，暂不支持自动提权安装，请改用管理员账号重试"
            )
        return
    uid_probe = await session.run("privilege_check_uid", "id -u", timeout=10)
    if not uid_probe.success:
        raise RuntimeError(f"无法探测远端用户权限（id -u 执行失败）: {redact_remote_log(uid_probe.log) or '无输出'}")
    if _first_non_empty_line(uid_probe.log) == "0":
        return
    sudo_probe = await session.run("privilege_check_sudo", "sudo -n true", timeout=10)
    if sudo_probe.success:
        session.elevated = True
        return
    if sudo_password:
        password_probe = await session.run_stdin("privilege_check_sudo_password", "sudo -S -p '' true", sudo_password, timeout=10)
        if password_probe.success:
            session.elevated = True
            session.sudo_password = sudo_password
            return
    hint = "，提供的 sudo 密码被拒绝，请重新输入" if sudo_password else "，请输入该用户的 sudo 密码"
    raise SudoPasswordRequiredError(
        f"SSH 用户 '{username}' 不是 root 且没有免密 sudo 权限{hint}"
    )


@dataclass
class SshSession:
    """一次 SSH 连接的会话封装：远程命令执行、提权包装与流式输出。"""

    conn: object
    # 提权模式：探测 sudo 权限通过后置位，后续远程命令统一加 sudo 前缀
    elevated: bool = False
    # 提权用 sudo 密码：经 stdin 传递给 ``sudo -S``，不出现在命令行与日志中
    sudo_password: str | None = None
    on_output: Callable[[InstallStepResult], Awaitable[None]] | None = None

    def _sudo_prefix(self) -> str:
        """返回当前提权模式下远程命令应加的 sudo 前缀，未提权时为空串。"""
        if not self.elevated:
            return ""
        return SUDO_PASSWORD_PREFIX if self.sudo_password else SUDO_ELEVATE_PREFIX

    def _needs_sudo_stdin(self) -> bool:
        """判断执行远程命令时是否需要经 stdin 写入 sudo 密码。"""
        return bool(self.elevated and self.sudo_password)

    def _wrap_command(self, command: str) -> str:
        """按提权状态包装远程命令：加 sudo 前缀并用 sh -c 包裹保证语义一致。"""
        if not self.elevated:
            return command
        # 使用 sh -c 包裹提权命令，保证 if/then/fi、&&、管道、重定向与变量赋值都在同一 root shell 中执行；
        # 密码模式在子 shell 开头执行 exec </dev/null，防止 sudo 命中缓存票据未消费 stdin 时密码泄露给子进程。
        body = f"exec </dev/null; {command}" if self.sudo_password else command
        return f"{self._sudo_prefix()}sh -c {shlex.quote(body)}"

    async def run(self, step: str, command: str, *, timeout: int | None = None, check: bool = False) -> InstallStepResult:
        """执行一条远程命令并返回脱敏后的步骤结果。

        安装脚本步骤在具备输出回调且非 paramiko 连接时走流式输出；需要
        sudo 密码时改走 ``run_stdin`` 经 stdin 传递。

        Args:
            step: 步骤标识（定长 token，写入任务日志 step 列）。
            command: 待执行的远程命令。
            timeout: 超时秒数，None 表示不限制。
            check: 为 True 时命令非零退出抛出 RuntimeError。

        Returns:
            包含成功标记、脱敏日志与耗时的 ``InstallStepResult``。

        Raises:
            RuntimeError: ``check`` 为 True 且命令执行失败时抛出。
        """
        actual_command = self._wrap_command(command)
        stdin_text = self.sudo_password if self._needs_sudo_stdin() else None
        start = time.monotonic()
        if step == "run_install_script" and self.on_output and not isinstance(self.conn, _ParamikoConn):
            return await asyncio.wait_for(self._stream_script(actual_command, self.on_output, stdin_text=stdin_text), timeout)
        if stdin_text is not None:
            return await self.run_stdin(step, actual_command, stdin_text, timeout=timeout, check=check)
        result = await self.conn.run(actual_command, check=check, timeout=timeout)
        output = "\n".join(part for part in (result.stdout, result.stderr) if part)
        success = int(result.exit_status or 0) == 0
        return InstallStepResult(
            step=step,
            success=success,
            log=redact_remote_log(output),
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    async def run_stdin(self, step: str, command: str, stdin_text: str, *, timeout: int | None = None, check: bool = False) -> InstallStepResult:
        """执行远程命令并经 stdin 写入 ``stdin_text``，用于向 ``sudo -S`` 传递密码。

        密码只写入 stdin，不出现在命令行（``ps``）或任务日志；返回日志经
        ``redact_remote_log`` 脱敏。
        """
        start = time.monotonic()
        if isinstance(self.conn, _ParamikoConn):
            result = await self.conn.run(command, check=check, timeout=timeout, stdin_text=stdin_text)
            output = "\n".join(part for part in (result.stdout, result.stderr) if part)
            success = int(result.exit_status or 0) == 0
            return InstallStepResult(
                step=step,
                success=success,
                log=redact_remote_log(output),
                duration_ms=int((time.monotonic() - start) * 1000),
            )

        async def _run_asyncssh() -> tuple[str, int]:
            """经 asyncssh 通道执行命令并从 stdin 写入密码，返回输出与退出码。"""
            async with self.conn.create_process(command, stderr=asyncssh.STDOUT, errors="replace", stdin=asyncssh.PIPE) as process:
                # asyncssh 的 SSHWriter.write 是同步方法（返回 None），不可 await；
                # 写 stdin 收尾必须用 write_eof()（只半关闭发送侧），close() 会关闭整个通道，
                # 客户端将收不到远端输出与退出码，wait() 的 exit_status 恒为 None
                process.stdin.write(stdin_text + "\n")
                process.stdin.write_eof()
                stdout_data = await process.stdout.read()
                result = await process.wait()
            output = stdout_data if isinstance(stdout_data, str) else (stdout_data or b"").decode("utf-8", "replace")
            return output, int(result.exit_status or 0)

        output, exit_status = await asyncio.wait_for(_run_asyncssh(), timeout)
        success = exit_status == 0
        if check and not success:
            raise RuntimeError(redact_remote_log(output) or f"command failed: {exit_status}")
        return InstallStepResult(
            step=step,
            success=success,
            log=redact_remote_log(output),
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    async def put_apk_transport(self, root: str, arch: str) -> None:
        """Write only the immutable release's architecture-specific apk fetcher to a private scope."""
        from .apk_ssh import dir_ok
        from .apk_fetch_artifact import descriptor
        if not dir_ok(root) or self._needs_sudo_stdin():
            raise ValueError("APK 传输器需要已登记的私有目录与免交互 SSH")
        binary,digest=await asyncio.to_thread(descriptor,arch)
        path=root+"/bin/wget"
        cmd=self._wrap_command(f"umask 077; set -C; cat >{path} && printf '%s  %s\\n' {digest} {path} | sha256sum -c - >/dev/null && chmod 0500 {path}")
        if isinstance(self.conn,_ParamikoConn):
            def put():
                stdin,stdout,stderr=self.conn.client.exec_command(cmd,timeout=30)
                try:
                    stdin.channel.sendall(binary);stdin.channel.shutdown_write()
                    return stdout.channel.recv_exit_status()
                finally:
                    stdin.close();stdout.close();stderr.close()
            status=await asyncio.wait_for(asyncio.to_thread(put),35)
        else:
            async def put():
                result=await self.conn.run(cmd,input=binary,encoding=None,check=False,timeout=30)
                return result.exit_status
            status=await asyncio.wait_for(put(),35)
        if status!=0:raise ValueError("目标未确认受信 APK 传输器")

    async def _stream_script(self, command: str, emit: Callable[[InstallStepResult], Awaitable[None]], *, stdin_text: str | None = None) -> InstallStepResult:
        """流式执行安装脚本，按批回传脱敏进度输出并隐藏私钥块。

        Args:
            command: 已包装的安装脚本命令。
            emit: 每批输出的异步回调。
            stdin_text: 可选的经 stdin 写入内容（sudo 密码）。

        Returns:
            脚本整体执行结果；输出超限时在消息中标注已截断。
        """
        started = time.monotonic()
        last = started - 1
        pending = ""
        batch = ""
        count = 0
        hidden = False
        create_kwargs: dict = {"stderr": asyncssh.STDOUT, "errors": "replace"}
        if stdin_text is not None:
            create_kwargs["stdin"] = asyncssh.PIPE
        async with self.conn.create_process(command, **create_kwargs) as process:
            if stdin_text is not None:
                # asyncssh 的 SSHWriter.write 是同步方法（返回 None），不可 await；
                # 写 stdin 收尾必须用 write_eof()（只半关闭发送侧），close() 会关闭整个通道
                process.stdin.write(stdin_text + "\n")
                process.stdin.write_eof()
            while True:
                chunk = await process.stdout.read(4096)
                lines = (pending + chunk).split("\n")
                pending = lines.pop() if chunk else ""
                if len(pending) > 16384:
                    pending = ""
                    hidden = True
                for line in lines:
                    if "BEGIN " in line and "PRIVATE KEY" in line:
                        hidden = True
                    if hidden:
                        if "END " in line and "PRIVATE KEY" in line:
                            hidden = False
                        continue
                    if line.strip():
                        text = re.sub(r"(?i)(?:token|authorization|secret|password|passphrase)\s*[:=].*", "***", line)
                        batch = (batch + redact_remote_log(text.strip())[:2000] + "\n")[-8000:]
                if batch and count < 300 and (not chunk or time.monotonic() - last >= 0.5):
                    await emit(InstallStepResult("run_install_script", True, batch.rstrip(), progress_current=4, progress_total=6))
                    count += 1
                    last = time.monotonic()
                    batch = ""
                if not chunk:
                    break
            result = await process.wait()
        ok = result.exit_status == 0
        message = "安装脚本已完成" if ok else f"安装脚本失败，退出码 {result.exit_status}"
        if count >= 300:
            message += "（输出已截断）"
        return InstallStepResult("run_install_script", ok, message, int((time.monotonic() - started) * 1000))

    def host_fingerprint(self) -> str:
        """返回当前连接远端主机密钥的 SHA-256 指纹（十六进制）。"""
        if isinstance(self.conn, _ParamikoConn):
            key = self.conn.client.get_transport().get_remote_server_key()
            return hashlib.sha256(key.asbytes()).hexdigest()
        key = self.conn.get_server_host_key()
        return key.get_fingerprint("sha256") if key else ""

    async def close(self) -> None:
        """关闭底层 SSH 连接并等待通道关闭完成。"""
        if isinstance(self.conn, _ParamikoConn):
            await asyncio.to_thread(self.conn.client.close)
        else:
            self.conn.close()
            await self.conn.wait_closed()

    async def put_text(self, remote_path: str, content: str, *, mode: int | None = None) -> InstallStepResult:
        """通过 SFTP 将文本内容写入远程文件。

        Args:
            remote_path: 远程目标文件路径。
            content: 待写入的文本内容。
            mode: 可选 Unix 权限位，非 ``None`` 时写入完成后对该文件 ``chmod``。

        Returns:
            ``InstallStepResult``：成功标记与耗时；``step`` 为定长 token，远程路径只落在 ``log``。
        """
        start = time.monotonic()
        async with self.conn.start_sftp_client() as sftp:
            async with sftp.open(remote_path, "w") as handle:
                await handle.write(content)
            if mode is not None:
                await sftp.chmod(remote_path, mode)
        # step 是定长 token（任务日志 step 列为 varchar(64)）；
        # 远程路径放 log，不能拼进 step（提权临时路径 57+9=66 字符会溢出）
        return InstallStepResult(
            step="put_text",
            success=True,
            log=f"written {remote_path}",
            duration_ms=int((time.monotonic() - start) * 1000),
        )


class SshExecutor:
    """SSH 执行器：按凭据建立 asyncssh 或 paramiko 连接并返回会话。"""

    async def connect(self, credential: PlainSshCredential, *, allow_unknown_host: bool = False) -> SshSession:
        """建立到目标节点的 SSH 连接。

        asyncssh 可用时走异步连接；否则在线程中回退 paramiko 同步连接。

        Args:
            credential: 明文凭据。
            allow_unknown_host: 为 True 时允许未知主机（无指纹固定时生效）。

        Returns:
            已连接的 ``SshSession``。
        """
        if isinstance(asyncssh, SimpleNamespace):
            return await asyncio.to_thread(self._connect_paramiko, credential, allow_unknown_host)
        conn = await asyncssh.connect(**build_connect_kwargs(credential, allow_unknown_host=allow_unknown_host))
        return SshSession(conn)

    def _connect_paramiko(self, credential: PlainSshCredential, allow_unknown_host: bool) -> SshSession:
        """使用 paramiko 同步建立 SSH 连接（asyncssh 不可用时的回退路径）。

        禁用弱算法（SHA-1 KEX、ssh-dss/ssh-rsa、CBC 等），按凭据配置主机
        密钥策略与私钥解析。

        Args:
            credential: 明文凭据。
            allow_unknown_host: 为 True 且无指纹固定时自动接受未知主机密钥。

        Returns:
            包装 paramiko 客户端的 ``SshSession``。

        Raises:
            Exception: 私钥无法解析时抛出最后一个解析错误。
        """
        import paramiko

        disabled_algorithms = {
            "kex": [
                "diffie-hellman-group1-sha1",
                "diffie-hellman-group14-sha1",
                "diffie-hellman-group-exchange-sha1",
            ],
            "pubkeys": ["ssh-dss", "ssh-rsa"],
            "keys": ["ssh-dss", "ssh-rsa"],
            "macs": ["hmac-md5", "hmac-md5-96", "hmac-sha1", "hmac-sha1-96"],
            "ciphers": ["3des-cbc", "aes128-cbc", "aes192-cbc", "aes256-cbc"],
        }
        client = paramiko.SSHClient()
        if credential.host_key_sha256:
            class PinnedPolicy(paramiko.MissingHostKeyPolicy):
                """按固定主机指纹校验的 paramiko 主机密钥策略。"""

                def missing_host_key(self, client, hostname, key):
                    """指纹不匹配时拒绝连接，匹配时静默接受。"""
                    if not _matches_host_key(credential.host_key_sha256, key.asbytes()):
                        raise paramiko.SSHException("SSH 主机指纹不匹配")

            client.set_missing_host_key_policy(PinnedPolicy())
        elif allow_unknown_host:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        kwargs = {
            "hostname": credential.host,
            "port": int(credential.port or 22),
            "username": credential.username,
            "timeout": 20,
            "look_for_keys": False,
            "allow_agent": False,
            "disabled_algorithms": disabled_algorithms,
        }
        if credential.auth_method == int(NodeSshCredential.AuthMethod.PASSWORD):
            kwargs["password"] = credential.password
        else:
            import io

            passphrase = credential.passphrase or None
            loaded_key = None
            last_error: Exception | None = None
            for key_cls in (paramiko.Ed25519Key, paramiko.ECDSAKey, paramiko.RSAKey):
                try:
                    loaded_key = key_cls.from_private_key(
                        io.StringIO(credential.private_key),
                        password=passphrase,
                    )
                    break
                except Exception as exc:
                    last_error = exc
            if loaded_key is None:
                raise last_error or ValueError("无法解析 SSH 私钥")
            kwargs["pkey"] = loaded_key
        client.connect(**kwargs)
        return SshSession(_ParamikoConn(client))


class _ParamikoResult:
    """paramiko 命令执行结果的统一载体。"""

    def __init__(self, stdout: str, stderr: str, exit_status: int):
        """保存标准输出、标准错误与退出码。"""
        self.stdout = stdout
        self.stderr = stderr
        self.exit_status = exit_status


class _ParamikoConn:
    """把同步 paramiko 客户端适配为与 asyncssh 连接一致的异步接口。"""

    def __init__(self, client):
        """保存 paramiko SSH 客户端实例。"""
        self.client = client

    async def run(self, command: str, *, check: bool = False, timeout: int | None = None, stdin_text: str | None = None):
        """在线程中执行远程命令并返回 ``_ParamikoResult``。

        Args:
            command: 待执行的远程命令。
            check: 为 True 且退出码非零时抛出 RuntimeError。
            timeout: 命令超时秒数。
            stdin_text: 可选的经 stdin 写入内容（sudo 密码）。

        Returns:
            包含输出与退出码的 ``_ParamikoResult``。

        Raises:
            RuntimeError: ``check`` 为 True 且命令失败时抛出。
        """
        def _run():
            """同步执行命令、写入 stdin 并收集输出与退出码。"""
            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            if stdin_text is not None:
                stdin.write(stdin_text + "\n")
                stdin.flush()
                stdin.channel.close_stdin()
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            status = stdout.channel.recv_exit_status()
            if check and status != 0:
                raise RuntimeError(err or out or f"command failed: {status}")
            return _ParamikoResult(out, err, status)

        return await asyncio.to_thread(_run)

    def start_sftp_client(self):
        """返回包装 paramiko SFTP 的异步客户端上下文。"""
        return _ParamikoSftp(self.client)


class _ParamikoSftp:
    """paramiko SFTP 客户端的异步上下文包装。"""

    def __init__(self, client):
        """保存 paramiko SSH 客户端，进入上下文时打开 SFTP 通道。"""
        self.client = client
        self.sftp = None

    async def __aenter__(self):
        """在线程中打开 SFTP 通道并返回自身。"""
        self.sftp = await asyncio.to_thread(self.client.open_sftp)
        return self

    async def __aexit__(self, exc_type, exc, tb):
        """退出上下文时关闭 SFTP 通道。"""
        if self.sftp:
            await asyncio.to_thread(self.sftp.close)

    def open(self, remote_path: str, mode: str):
        """打开远程文件并返回异步文件句柄包装。"""
        return _ParamikoFile(self.sftp, remote_path, mode)

    async def chmod(self, remote_path: str, mode: int):
        """在线程中修改远程文件权限位。"""
        await asyncio.to_thread(self.sftp.chmod, remote_path, mode)


class _ParamikoFile:
    """paramiko 远程文件句柄的异步上下文包装。"""

    def __init__(self, sftp, remote_path: str, mode: str):
        """保存 SFTP 客户端、远程路径与打开模式，进入上下文时打开文件。"""
        self.sftp = sftp
        self.remote_path = remote_path
        self.mode = mode
        self.handle = None

    async def __aenter__(self):
        """在线程中打开远程文件并返回自身。"""
        self.handle = await asyncio.to_thread(self.sftp.open, self.remote_path, self.mode)
        return self

    async def __aexit__(self, exc_type, exc, tb):
        """退出上下文时关闭远程文件句柄。"""
        if self.handle:
            await asyncio.to_thread(self.handle.close)

    async def write(self, content: str):
        """在线程中向远程文件写入文本内容。"""
        await asyncio.to_thread(self.handle.write, content)
