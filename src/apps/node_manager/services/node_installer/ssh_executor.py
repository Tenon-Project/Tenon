from __future__ import annotations

import asyncio
import re
import time
from dataclasses import dataclass
from types import SimpleNamespace

from src.apps.node_manager.models import NodeSshCredential
from src.apps.node_manager.services.node_installer.contracts import InstallStepResult, PlainSshCredential, TargetPlatform

try:
    import asyncssh  # type: ignore
except Exception:
    def _missing(*args, **kwargs):
        raise RuntimeError("asyncssh 未安装")

    asyncssh = SimpleNamespace(connect=_missing, import_private_key=_missing)


TOKEN_LINE_RE = re.compile(r'(client_token\s*=\s*")[^"]*(")', re.IGNORECASE)
SECRET_LINE_RE = re.compile(r'((?:password|passphrase)\s*=\s*")[^"]*(")', re.IGNORECASE)
SECRET_KV_RE = re.compile(r"((?:password|passphrase)\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s&;,]+)", re.IGNORECASE)
PRESIGNED_QUERY_RE = re.compile(r"([?&](?:X-Amz-[^=\s&]+|AWSAccessKeyId|Signature|Expires|X-Amz-Signature|X-Amz-Credential|X-Amz-Security-Token)=[^&\s]+)")


def redact_remote_log(text: str) -> str:
    redacted = TOKEN_LINE_RE.sub(r"\1***\2", str(text or ""))
    redacted = SECRET_LINE_RE.sub(r"\1***\2", redacted)
    redacted = SECRET_KV_RE.sub(r"\1***", redacted)
    return PRESIGNED_QUERY_RE.sub(lambda match: match.group(0).split("=")[0] + "=***", redacted)


def build_connect_kwargs(credential: PlainSshCredential, *, allow_unknown_host: bool = False, login_timeout: int = 20) -> dict:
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
        target["client_keys"] = [asyncssh.import_private_key(credential.private_key, passphrase=credential.passphrase or None)]
    if credential.host_key_sha256 and not allow_unknown_host:
        target["pinned_host_key"] = credential.host_key_sha256
    return target


def normalize_remote_os(value: str) -> str:
    text = str(value or "").strip().lower()
    if text.startswith(("win", "mingw", "msys", "cygwin")):
        return "windows"
    if text.startswith("linux"):
        return "linux"
    raise ValueError(f"不支持的远端系统: {value}")


def normalize_remote_arch(value: str) -> str:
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
    for line in str(text or "").splitlines():
        stripped = line.strip()
        if stripped:
            return stripped
    return ""


async def detect_target_platform(session: "SshSession") -> TargetPlatform:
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


@dataclass
class SshSession:
    conn: object

    async def run(self, step: str, command: str, *, timeout: int | None = None, check: bool = False) -> InstallStepResult:
        start = time.monotonic()
        result = await self.conn.run(command, check=check, timeout=timeout)
        output = "\n".join(part for part in (result.stdout, result.stderr) if part)
        success = int(result.exit_status or 0) == 0
        return InstallStepResult(
            step=step,
            success=success,
            log=redact_remote_log(output),
            duration_ms=int((time.monotonic() - start) * 1000),
        )

    async def put_text(self, remote_path: str, content: str, *, mode: int | None = None) -> InstallStepResult:
        start = time.monotonic()
        async with self.conn.start_sftp_client() as sftp:
            async with sftp.open(remote_path, "w") as handle:
                await handle.write(content)
            if mode is not None:
                await sftp.chmod(remote_path, mode)
        return InstallStepResult(
            step=f"put_text:{remote_path}",
            success=True,
            log=f"written {remote_path}",
            duration_ms=int((time.monotonic() - start) * 1000),
        )


class SshExecutor:
    async def connect(self, credential: PlainSshCredential, *, allow_unknown_host: bool = False) -> SshSession:
        try:
            conn = await asyncssh.connect(**build_connect_kwargs(credential, allow_unknown_host=allow_unknown_host))
            return SshSession(conn)
        except RuntimeError:
            return await asyncio.to_thread(self._connect_paramiko, credential, allow_unknown_host)

    def _connect_paramiko(self, credential: PlainSshCredential, allow_unknown_host: bool) -> SshSession:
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
        if allow_unknown_host:
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        else:
            client.load_system_host_keys()
            client.set_missing_host_key_policy(paramiko.RejectPolicy())
        kwargs = {
            "hostname": credential.host,
            "port": int(credential.port or 22),
            "username": credential.username,
            "timeout": 20,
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
    def __init__(self, stdout: str, stderr: str, exit_status: int):
        self.stdout = stdout
        self.stderr = stderr
        self.exit_status = exit_status


class _ParamikoConn:
    def __init__(self, client):
        self.client = client

    async def run(self, command: str, *, check: bool = False, timeout: int | None = None):
        def _run():
            stdin, stdout, stderr = self.client.exec_command(command, timeout=timeout)
            del stdin
            out = stdout.read().decode("utf-8", errors="replace")
            err = stderr.read().decode("utf-8", errors="replace")
            status = stdout.channel.recv_exit_status()
            if check and status != 0:
                raise RuntimeError(err or out or f"command failed: {status}")
            return _ParamikoResult(out, err, status)

        return await asyncio.to_thread(_run)

    def start_sftp_client(self):
        return _ParamikoSftp(self.client)


class _ParamikoSftp:
    def __init__(self, client):
        self.client = client
        self.sftp = None

    async def __aenter__(self):
        self.sftp = await asyncio.to_thread(self.client.open_sftp)
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self.sftp:
            await asyncio.to_thread(self.sftp.close)

    def open(self, remote_path: str, mode: str):
        return _ParamikoFile(self.sftp, remote_path, mode)

    async def chmod(self, remote_path: str, mode: int):
        await asyncio.to_thread(self.sftp.chmod, remote_path, mode)


class _ParamikoFile:
    def __init__(self, sftp, remote_path: str, mode: str):
        self.sftp = sftp
        self.remote_path = remote_path
        self.mode = mode
        self.handle = None

    async def __aenter__(self):
        self.handle = await asyncio.to_thread(self.sftp.open, self.remote_path, self.mode)
        return self

    async def __aexit__(self, exc_type, exc, tb):
        if self.handle:
            await asyncio.to_thread(self.handle.close)

    async def write(self, content: str):
        await asyncio.to_thread(self.handle.write, content)
