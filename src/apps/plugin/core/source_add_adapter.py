"""在不做 checkout 的前提下，把有界的普通 Git 文件以一次原子提交加入仓库。"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from src.apps.plugin.core.network_policy import policy_from_egress, resolve_network_target
from src.apps.plugin.core.source_archive_adapter import (
    _SshCredential, _git_environment, _parse_credential, _validate_ref, _validate_repository_url,
)
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError, PluginValidationError

MAX_FILES = 20
MAX_FILE_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 4 * 1024 * 1024
_SHA = re.compile(r"^[0-9a-f]{40}$")
_LFS = b"version https://git-lfs.github.com/spec/v1"


def parse_files(files):
    """校验并解析上传文件列表：限制数量/大小、拒绝危险路径与 LFS 指针，返回路径到内容的字典。

    Raises:
        PluginValidationError: 字段、路径、大小或文件/目录冲突校验失败。
    """
    if type(files) is not list or not 1 <= len(files) <= MAX_FILES:
        raise PluginValidationError("Invalid number of upload files")
    result = {}
    total = 0
    for item in files:
        if type(item) is not dict or set(item) != {"path", "content_base64"}:
            raise PluginValidationError("Invalid upload fields")
        path, encoded = item["path"], item["content_base64"]
        if (
            type(path) is not str or type(encoded) is not str
            or not path or path != path.strip() or len(path) > 512
            or "\\" in path or any(ord(c) < 32 or ord(c) == 127 for c in path)
            or any(not p or p in {".", ".."} or p.casefold() == ".git" for p in path.split("/"))
            or path in result or len(encoded) > 4 * ((MAX_FILE_BYTES + 2) // 3)
        ):
            raise PluginValidationError("Invalid upload path or size")
        try:
            raw = base64.b64decode(encoded, validate=True)
            # 严格校验 UTF-8 路径：拒绝代理对字符，避免泄漏 Git argv 报错细节。
            path.encode("utf-8")
        except (ValueError, UnicodeError, binascii.Error) as exc:
            raise PluginValidationError("Invalid base64 or path") from exc
        total += len(raw)
        if len(raw) > MAX_FILE_BYTES or total > MAX_TOTAL_BYTES or raw.startswith(_LFS):
            raise PluginValidationError("Upload limit exceeded or unsupported LFS pointer")
        result[path] = raw
    paths = sorted(result)
    if any(right.startswith(left + "/") for left, right in zip(paths, paths[1:])):
        raise PluginValidationError("File and directory paths collide")
    # 字典序不保证每个后代路径紧跟其前缀，需逐层展开检查所有祖先目录。
    if any("/".join(path.split("/")[:i]) in result for path in paths for i in range(1,len(path.split("/")))):
        raise PluginValidationError("File and directory paths collide")
    return result


def files_scope_digest(files):
    """计算文件集的摘要，用于把凭据授权范围绑定到确切内容与路径。

    Args:
        files: 上传文件路径到内容的映射（parse_files 的返回值）。

    Returns:
        文件集规范化 JSON 的 SHA-256 十六进制摘要。
    """
    # 凭据授权范围绑定到确切的字节与路径，而不仅仅是分支名。
    return hashlib.sha256(json.dumps(files, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")).hexdigest()


def _run_checked(run, ref, target_ref, base_commit, files, message, env, author, email, new_branch):
    """在临时裸仓库中执行完整的校验-暂存-提交-推送流程，任一环节冲突即抛异常。

    Returns:
        新提交的 SHA。
    """
    # 只 fetch 请求的源分支。对空仓库而言，任何已存在的 ref 都视为冲突：
    # 不得意外向已有仓库执行初始化提交。
    if base_commit:
        found = run("ls-remote", "--heads", "origin", ref).stdout.strip()
        expected = (base_commit + "\t" + ref).encode("ascii")
        if found != expected:
            raise PluginConflictError("Branch changed since the file list was opened")
        run("fetch", "--depth=1", "origin", ref)
        if run("rev-parse", "FETCH_HEAD").stdout.decode().strip() != base_commit:
            raise PluginConflictError("Branch changed since the file list was opened")
        run("read-tree", base_commit)
        if new_branch and run("ls-remote", "--heads", "origin", target_ref).stdout.strip():
            raise PluginConflictError("Target branch already exists")
        for path in files:
            parts = path.split("/")
            for i in range(1, len(parts)+1):
                candidate = "/".join(parts[:i])
                entry = run("ls-tree", "-z", base_commit, "--", ":(literal)" + candidate).stdout
                if not entry:
                    continue
                fields, sep, original = entry.partition(b"\t")
                mode = fields.split()
                if not sep or original != candidate.encode("utf-8") + b"\0" or len(mode) != 3:
                    raise PluginValidationError("Could not validate existing path")
                if i == len(parts) or mode[:2] != [b"040000", b"tree"]:
                    raise PluginConflictError("Uploaded file collides with an existing repository path")
    else:
        if new_branch or run("ls-remote", "origin").stdout.strip():
            raise PluginConflictError("Repository is no longer empty")
        run("read-tree", "--empty")
    for path, raw in files.items():
        blob = run("hash-object", "-w", "--stdin", data=raw).stdout.decode().strip()
        run("update-index", "--add", "--cacheinfo", "100644," + blob + "," + path)
    # 检查最终暂存树，包括本次新增的 .gitattributes 是否引入 filter/LFS。
    for path in files:
        fields = run("-c", "core.attributesFile=/dev/null", "check-attr", "--cached", "-z", "filter", "--", path).stdout.split(b"\0")
        if len(fields) != 4 or fields[:2] != [path.encode("utf-8"), b"filter"] or fields[3] != b"":
            raise PluginValidationError("Could not verify Git attributes")
        if fields[2] not in (b"unspecified", b"unset"):
            raise PluginValidationError("Git LFS or filter-tracked upload is unsupported")
    tree = run("write-tree").stdout.decode().strip()
    env["GIT_AUTHOR_NAME"] = env["GIT_COMMITTER_NAME"] = author
    env["GIT_AUTHOR_EMAIL"] = env["GIT_COMMITTER_EMAIL"] = email
    parent = ("-p", base_commit) if base_commit else ()
    child = run("commit-tree", tree, *parent, "-F", "-", data=message.encode("utf-8")).stdout.decode().strip()
    expected_old = "" if new_branch or not base_commit else base_commit
    push = run("push", "--porcelain", f"--force-with-lease={target_ref}:{expected_old}", "origin", f"{child}:{target_ref}", check=False)
    if push.returncode:
        out = push.stdout + push.stderr
        if any(x in out for x in (b"stale info", b"fetch first", b"non-fast-forward", b"incorrect old value provided")) or b"cannot lock ref" in out:
            raise PluginConflictError("Target branch changed")
        raise PluginPermissionError("Git push rejected by repository permissions or branch policy")
    return child


def commit_added_files(*, url, branch, target_branch, base_commit, files, message, description,
                       author, email, credential, egress_definition):
    """把上传文件集合作为 base_commit 的子提交推送到目标分支（--force-with-lease 防覆盖）。

    全程在临时裸仓库中完成，不 checkout 工作区；分支变动、路径冲突或
    推送被拒时抛出对应的插件异常。

    Returns:
        新提交的 SHA。

    Raises:
        PluginValidationError: 仓库地址、ref、编辑参数或文件集不合法。
        PluginPermissionError: SSH 凭据不符或推送被仓库策略拒绝。
        PluginConflictError: 分支已变动或目标分支已存在。
    """
    files = parse_files(files)
    try:
        url = _validate_repository_url(url, allow_loopback=True)
        branch = _validate_ref(branch)
        target_branch = _validate_ref(target_branch)
    except ValueError as exc:
        raise PluginValidationError("Invalid repository or ref") from exc
    target = urlsplit(url)
    if (target.scheme != "ssh" or (base_commit and not _SHA.fullmatch(base_commit))
        or not message.strip() or len(message) > 500 or len(description) > 2000
        or any(ord(c) < 32 or ord(c) == 127 for c in message)
        or any((ord(c) < 32 and c not in "\n\t") or ord(c) == 127 for c in description)
        or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", author)
        or not re.fullmatch(r"[^<>\s]+@[^<>\s]+", email) or len(email) > 254):
        raise PluginValidationError("Invalid editor arguments")
    key = _parse_credential(credential)
    if not isinstance(key, _SshCredential):
        raise PluginPermissionError("Editor requires a user SSH credential")
    port = target.port or 22
    addresses = resolve_network_target("ssh",target.hostname,port,policy_from_egress(egress_definition))
    ref, target_ref = "refs/heads/" + branch, "refs/heads/" + target_branch
    message = message + ("\n\n" + description if description else "")
    with tempfile.TemporaryDirectory(prefix="sm-code-add-") as folder:
        root = Path(folder)
        env = _git_environment(key, root)
        env["GIT_ATTR_NOSYSTEM"] = "1"
        alias = target.hostname if port == 22 else f"[{target.hostname}]:{port}"
        wrapper = root / "git-ssh.sh"
        wrapper.write_text("#!/bin/sh\n" +
            f'exec /usr/bin/ssh -F /dev/null -i "{root / "git-deploy-key"}" '
            '-o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes '
            f'-o UserKnownHostsFile="{root / "known_hosts"}" -o HostName="{addresses[0]}" '
            f'-o HostKeyAlias="{alias}" "$@"\n', encoding="utf-8")
        repo = root / "repo"
        repo.mkdir(mode=0o700)
        def run(*args, data=None, check=True):
            """在临时裸仓库中执行受限 Git 命令，返回命令失败时抛插件异常。"""
            result = subprocess.run(["git","-c","core.hooksPath=/dev/null","-c","protocol.file.allow=never",
                "-c","submodule.recurse=false","-c","core.protectHFS=true","-c","core.protectNTFS=true",*args], cwd=repo, env=env, input=data, capture_output=True, timeout=90)
            if check and result.returncode:
                raise PluginPermissionError("Git repository operation rejected")
            return result
        run("init","--bare","--quiet")
        # 显式校验分支 ref 格式，不接受任意 git revision 语法。
        run("check-ref-format",ref)
        run("check-ref-format",target_ref)
        run("remote","add","origin",url)
        return _run_checked(run,ref,target_ref,base_commit,files,message,env,author,email,branch!=target_branch)
