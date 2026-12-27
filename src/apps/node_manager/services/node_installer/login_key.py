"""节点登录密钥的配置与撤回：经 SSH 写入 Ed25519 公钥并验证、失败时回滚。"""
from __future__ import annotations

import shlex
from dataclasses import replace
from typing import Awaitable, Callable

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .contracts import PlainSshCredential
from .ssh_executor import SshExecutor, SshSession


_UPDATE_KEYS = r"""
import fcntl, os, pathlib, stat, sys, tempfile
os.umask(0o077)
directory = pathlib.Path.home() / '.ssh'
directory.mkdir(mode=0o700, exist_ok=True)
fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
fcntl.flock(fd, fcntl.LOCK_EX)
meta = os.fstat(fd)
if meta.st_uid != os.getuid() or meta.st_mode & 0o022:
    sys.exit(1)
os.fchdir(fd)
path = pathlib.Path('authorized_keys')
try:
    info = path.lstat()
except FileNotFoundError:
    before = b''
else:
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1 or info.st_size > 4194304:
        sys.exit(1)
    before = path.read_bytes()
entry = sys.argv[2].encode('ascii')
if sys.argv[1] == 'add':
    if entry in before.splitlines():
        sys.exit(0)
    after = before + (b'\n' if before and not before.endswith(b'\n') else b'') + entry + b'\n'
else:
    after = b''.join(row for row in before.splitlines(True) if row.rstrip(b'\r\n') != entry)
    if after == before:
        sys.exit(0)
with tempfile.NamedTemporaryFile(dir='.', delete=False) as tmp:
    tmp.write(after)
    tmp.flush()
    os.fsync(tmp.fileno())
try:
    if (path.read_bytes() if path.exists() else b'') != before:
        sys.exit(1)
    os.replace(tmp.name, path)
finally:
    pathlib.Path(tmp.name).unlink(missing_ok=True)
"""


def key_command(entry: str, *, remove: bool = False) -> str:
    """构造在目标机添加或删除 authorized_keys 条目的远程命令。"""
    return shlex.join(['python3', '-c', _UPDATE_KEYS, 'remove' if remove else 'add', entry])


async def provision_login_key(
    session: SshSession,
    executor: SshExecutor,
    credential: PlainSshCredential,
    node_id: str,
    save: Callable[[PlainSshCredential], Awaitable[None]],
) -> None:
    """在既有 SSH 密码连接上生成 Ed25519 密钥对、写入公钥并用新凭据验证。

    任一环节失败都会撤回本次写入的公钥并保留原凭据。

    Args:
        session: 已建立的 SSH 会话。
        executor: SSH 执行器（用于以新凭据探测连通性）。
        credential: 当前明文 SSH 凭据（密码方式）。
        node_id: 节点 ID（用于生成公钥注释）。
        save: 验证成功后保存新凭据的回调。

    Raises:
        ValueError: 缺少已验证的主机指纹或认证方式非密码时抛出。
        RuntimeError: 公钥写入、验证或撤回失败时抛出。
    """
    fingerprint = session.host_fingerprint()
    if not fingerprint or credential.auth_method != 1:
        raise ValueError("配置登录密钥需要已验证的 SSH 密码连接和主机指纹")
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(serialization.Encoding.OpenSSH, serialization.PublicFormat.OpenSSH)
    entry = f"{public.decode('ascii')} tenon-{node_id}"
    candidate = replace(
        credential, auth_method=2, password="", passphrase="", host_key_sha256=fingerprint,
        private_key=key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.OpenSSH, serialization.NoEncryption()
        ).decode('ascii'),
    )
    try:
        result = await session.run("ssh_key", key_command(entry), timeout=15)
        if not result.success:
            raise RuntimeError("写入 SSH 公钥失败，请检查目标用户的 .ssh 权限及 Python 3 环境")
        probe = await executor.connect(candidate, allow_unknown_host=False)
        try:
            if probe.host_fingerprint() != fingerprint:
                raise RuntimeError("主机指纹变化")
        finally:
            await probe.close()
        await save(candidate)
    except BaseException as exc:
        try:
            cleanup = await session.run("ssh_key_remove", key_command(entry, remove=True), timeout=15)
            if not cleanup.success:
                raise RuntimeError
        except Exception:
            raise RuntimeError(f"登录密钥配置失败，请检查目标机 authorized_keys 中的 tenon-{node_id} 公钥") from None
        if not isinstance(exc, Exception):
            raise
        raise RuntimeError("登录密钥配置或验证失败，已撤回本次公钥并保留原凭据") from None
