"""隔离环境下的 Git 单文件编辑：以精确 ref 比较交换（compare-and-swap）方式提交。"""

from __future__ import annotations

import os
import re
import signal
import subprocess
import tempfile
import time
from pathlib import Path
from urllib.parse import urlsplit

from src.apps.plugin.core.network_policy import (
    policy_from_egress,
    resolve_network_target,
)
from src.apps.plugin.core.source_archive_adapter import (
    _SshCredential,
    _git_environment,
    _parse_credential,
    _validate_ref,
    _validate_repository_url,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginPermissionError,
    PluginValidationError,
    PluginUnavailableError,
)

MAX_EDIT_BYTES = 512 * 1024
GIT_EDIT_TIMEOUT_SECONDS = 35
_SHA = re.compile(r"^[0-9a-f]{40}$")
_LFS = b"version https://git-lfs.github.com/spec/v1"


def _text(raw: bytes) -> bool:
    """判断字节内容是否属于可编辑的小型普通 UTF-8 文本（排除超限、二进制与 LFS 指针）。"""
    if len(raw) > MAX_EDIT_BYTES or b"\0" in raw or raw.startswith(_LFS):
        return False
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def commit_file(
    *,
    url: str,
    branch: str,
    base_commit: str,
    path: str,
    content: str,
    message: str,
    author: str,
    email: str,
    credential: str,
    egress_definition,
) -> str:
    """在 base_commit 之上创建单个子提交，并以 --force-with-lease 原子更新该旧 ref。

    全程在临时裸仓库中完成，不 checkout、不执行仓库文件；分支在文件打开后
    发生变动时抛出 PluginConflictError，调用方需重新读取后再试。

    Returns:
        新提交的 SHA。

    Raises:
        PluginValidationError: 仓库、ref、路径、提交信息或文件内容不合法。
        PluginPermissionError: SSH 凭据不符或推送被仓库策略拒绝。
        PluginConflictError: 分支头已变动或提交父节点校验失败。
        PluginUnavailableError: 超过编辑时限（可重试）。
    """
    url = _validate_repository_url(url, allow_loopback=True)
    target = urlsplit(url)
    branch = _validate_ref(branch)
    if target.scheme != "ssh" or not _SHA.fullmatch(base_commit):
        raise PluginValidationError("Invalid editor repository or commit")
    if (
        not path
        or len(path) > 512
        or "\\" in path
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in path)
        or any(
            not part or part in {".", ".."} or part.lower() == ".git"
            for part in path.split("/")
        )
    ):
        raise PluginValidationError("Invalid editor path")
    if (
        not message.strip()
        or len(message) > 500
        or any(ord(ch) < 32 or ord(ch) == 127 for ch in message)
    ):
        raise PluginValidationError("Invalid commit message")
    if (
        not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", author)
        or not re.fullmatch(r"[^<>\s]+@[^<>\s]+", email)
        or len(email) > 254
    ):
        raise PluginValidationError("Invalid author")
    try:
        encoded = content.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise PluginValidationError("Invalid UTF-8") from exc
    if not _text(encoded):
        raise PluginValidationError("Only small ordinary UTF-8 files are editable")
    key = _parse_credential(credential)
    if not isinstance(key, _SshCredential):
        raise PluginPermissionError("Editor requires a user SSH credential")
    port = target.port or 22
    addresses = resolve_network_target(
        "ssh", target.hostname, port, policy_from_egress(egress_definition)
    )
    ref = "refs/heads/" + branch
    with tempfile.TemporaryDirectory(prefix="sm-code-edit-") as folder:
        root = Path(folder)
        env = _git_environment(key, root)
        env["GIT_ATTR_NOSYSTEM"] = "1"
        alias = target.hostname if port == 22 else f"[{target.hostname}]:{port}"
        wrapper = root / "git-ssh.sh"
        wrapper.write_text(
            "#!/bin/sh\n"
            f'exec /usr/bin/ssh -F /dev/null -i "{root / "git-deploy-key"}" '
            f"-o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes "
            f'-o UserKnownHostsFile="{root / "known_hosts"}" -o HostName="{addresses[0]}" '
            f'-o HostKeyAlias="{alias}" "$@"\n',
            encoding="utf-8",
        )
        repo = root / "repo"
        repo.mkdir(mode=0o700)

        deadline = time.monotonic() + GIT_EDIT_TIMEOUT_SECONDS

        def run(*args, data=None, check=True):
            """在编辑时限内执行受限 Git 命令，超时或命令失败时抛插件异常。"""
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise PluginUnavailableError("Git edit deadline exceeded; verify branch head", retryable=True)
            argv = [
                "git", "-c", "core.hooksPath=/dev/null",
                "-c", "protocol.file.allow=never", "-c", "submodule.recurse=false", *args,
            ]
            # 到期时整体终止该隔离的 Git+SSH 进程组，避免残留子进程。
            with subprocess.Popen(
                argv, cwd=repo, env=env, start_new_session=True,
                stdin=subprocess.PIPE if data is not None else subprocess.DEVNULL,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            ) as process:
                try:
                    stdout, stderr = process.communicate(input=data, timeout=remaining)
                except subprocess.TimeoutExpired as exc:
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    process.communicate()
                    raise PluginUnavailableError("Git edit deadline exceeded; verify branch head", retryable=True) from exc
                result = subprocess.CompletedProcess(argv, process.returncode, stdout, stderr)
            if check and result.returncode:
                raise PluginPermissionError("Git repository operation rejected")
            return result

        run("init", "--bare", "--quiet")
        run("remote", "add", "origin", url)
        run("fetch", "--depth=1", "origin", ref)
        head = run("rev-parse", "FETCH_HEAD").stdout.decode().strip()
        if head != base_commit:
            raise PluginConflictError("Branch changed since the file was opened")
        # 仅做 Git 树查询，绝不 checkout 或执行仓库内文件。
        entry = run("ls-tree", "-z", base_commit, "--", ":(literal)" + path).stdout
        fields, sep, original_path = entry.partition(b"\t")
        parts = fields.split()
        if (
            not sep
            or original_path != path.encode("utf-8") + b"\0"
            or len(parts) != 3
            or parts[0] not in {b"100644", b"100755"}
            or parts[1] != b"blob"
        ):
            raise PluginValidationError("Not an ordinary file")
        blob = parts[2].decode("ascii")
        size = int(run("cat-file", "-s", blob).stdout)
        if not 0 <= size <= MAX_EDIT_BYTES:
            raise PluginValidationError("File exceeds edit limit")
        old = run("cat-file", "blob", blob).stdout
        if not _text(old):
            raise PluginValidationError("Not editable UTF-8 text")
        if old == encoded:
            raise PluginValidationError("File is unchanged")
        run("read-tree", base_commit)
        attributes = run(
            "-c",
            "core.attributesFile=/dev/null",
            "check-attr",
            "--cached",
            "-z",
            "filter",
            "--",
            path,
        ).stdout.split(b"\0")
        if (
            len(attributes) != 4
            or attributes[0] != path.encode("utf-8")
            or attributes[1] != b"filter"
            or attributes[3] != b""
        ):
            raise PluginValidationError("Git attributes could not be verified")
        if attributes[2] == b"lfs":
            raise PluginValidationError("Git LFS files cannot be edited")
        new_blob = (
            run("hash-object", "-w", "--stdin", data=encoded).stdout.decode().strip()
        )
        run("update-index", "--cacheinfo", f"{parts[0].decode()},{new_blob},{path}")
        tree = run("write-tree").stdout.decode().strip()
        # 除用户提供的作者身份外，不使用任何仓库配置的钩子。
        env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = author
        env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = email
        child = (
            run("commit-tree", tree, "-p", base_commit, "-m", message)
            .stdout.decode()
            .strip()
        )
        if run("rev-parse", child + "^").stdout.decode().strip() != base_commit:
            raise PluginConflictError("Invalid commit parent")
        # lease 在 receive-pack 期间校验远端实际通告的旧 ref；
        # 新提交必然是 base 的直接子提交，因此不可能改写历史。
        push = run(
            "push",
            "--porcelain",
            f"--force-with-lease={ref}:{base_commit}",
            "origin",
            f"{child}:{ref}",
            check=False,
        )
        if push.returncode:
            result = push.stdout + push.stderr
            if (
                b"stale info" in result
                or b"fetch first" in result
                or b"non-fast-forward" in result
                or b"incorrect old value provided" in result
                or re.search(
                    rb"cannot lock ref .*: is at [0-9a-f]+ but expected [0-9a-f]+",
                    result,
                )
            ):
                raise PluginConflictError("Branch changed since the file was opened")
            raise PluginPermissionError(
                "Git push rejected by repository permissions or branch policy"
            )
        return child
