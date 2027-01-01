from __future__ import annotations

import bz2
import gzip
import hashlib
import io
import lzma
import os
import shutil
import subprocess
import tarfile
import tempfile
import uuid
from pathlib import Path
from typing import BinaryIO
from contextlib import ExitStack

from django.conf import settings
from django.db import IntegrityError, transaction

from src.apps.container_image.models import ContainerImageBuildContext, ContainerImageBuildContextVersion
from src.util.logger import Log
from src.util.s3Utils import (
    absolute_url,
    get_s3_object_info,
    get_presigned_put_url,
    get_presigned_url,
    upload_file_to_s3,
)


BUILD_CONTEXT_ROOT = "container-image-build-contexts"
BUILD_CONTEXT_UPLOAD_EXPIRES = 6 * 60 * 60
BUILD_CONTEXT_ARCHIVE_EXPIRES = 6 * 60 * 60
MAX_DOCKERFILE_BYTES = 512 * 1024
MAX_TEXT_FILE_BYTES = 1024 * 1024
MAX_EDITOR_COMMIT_BYTES = 5 * 1024 * 1024
MAX_TEXT_CACHE_FILE_BYTES = 256 * 1024
MAX_TEXT_CACHE_TOTAL_BYTES = 1024 * 1024
MAX_REPO_FILES = 5000
MAX_REPO_BYTES = 1024 * 1024 * 1024
ARCHIVE_CHUNK_BYTES = 64 * 1024
MAX_ARCHIVE_MEMBERS = MAX_REPO_FILES * 10
MAX_ARCHIVE_METADATA_BYTES = 1024 * 1024
MAX_ARCHIVE_SOURCE_BYTES = MAX_REPO_BYTES + 32 * 1024 * 1024
MAX_ARCHIVE_LZMA_MEMORY_BYTES = 128 * 1024 * 1024


class BuildContextError(Exception):
    """Build Context 校验、Git 操作或物化失败异常。"""
    pass


def _repo_root() -> Path:
    """获取并确保 Build Context 裸 Git 仓库根目录存在。

    Returns:
        本地裸仓库根目录 ``Path`` 对象。
    """
    root = Path(settings.BASE_DIR) / "data" / "container-image-build-contexts" / "repos"
    root.mkdir(parents=True, exist_ok=True)
    return root


def _run_git(args: list[str], *, cwd: Path | None = None, input_text: str | None = None, timeout: int = 60) -> str:
    """执行 Git 子命令并返回标准输出文本。

    Args:
        args: 传给 ``git`` 的参数列表。
        cwd: 可选工作目录。
        input_text: 可选标准输入内容。
        timeout: 子进程超时秒数。

    Returns:
        去除首尾空白的标准输出字符串。

    Raises:
        BuildContextError: Git 命令返回非零退出码。
    """
    result = subprocess.run(
        ["git", *args],
        cwd=str(cwd) if cwd else None,
        input=input_text,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0:
        raise BuildContextError((result.stderr or result.stdout or "git command failed").strip())
    return result.stdout.strip()


def normalize_build_context_name(name: str) -> str:
    """清洗并校验 Build Context 名称。

    Args:
        name: 原始名称字符串。

    Returns:
        去除首尾空白后的合法名称。

    Raises:
        BuildContextError: 名称为空或超过 128 字符。
    """
    value = str(name or "").strip()
    if not value or len(value) > 128:
        raise BuildContextError("Build Context 名称不能为空或超过128字符")
    return value


def normalize_branch(branch: str | None) -> str:
    """清洗并校验 Git 分支名称。

    Args:
        branch: 原始分支名，为空时默认 ``main``。

    Returns:
        合法分支名字符串。

    Raises:
        BuildContextError: 分支名长度超限或包含非法字符。
    """
    value = str(branch or "main").strip() or "main"
    if len(value) > 128 or value.startswith("-") or ".." in value or value.endswith(".lock"):
        raise BuildContextError("分支名称不合法")
    if any(ch in value for ch in " ~^:?*[\\"):
        raise BuildContextError("分支名称包含非法字符")
    return value


def normalize_version(version: str | None) -> str:
    """清洗并校验版本号，为空时生成随机版本号。

    Args:
        version: 原始版本号字符串。

    Returns:
        合法版本号字符串。

    Raises:
        BuildContextError: 版本号过长或包含非法路径分隔符。
    """
    value = str(version or "").strip()
    if not value:
        value = f"v-{uuid.uuid4().hex[:12]}"
    if len(value) > 128 or any(ch in value for ch in "\x00/\\"):
        raise BuildContextError("版本号不合法")
    return value


def normalize_repo_path(path: str) -> str:
    """规范化并校验仓库内相对文件路径。

    Args:
        path: 原始相对路径。

    Returns:
        使用 ``/`` 分隔的安全相对路径。

    Raises:
        BuildContextError: 路径为空、为绝对路径或包含 ``.``、``..``、空字节。
    """
    raw = str(path or "").strip().replace("\\", "/")
    if not raw or raw.startswith("/") or "\x00" in raw:
        raise BuildContextError("文件路径不合法")
    parts = [part for part in raw.split("/") if part]
    if not parts or any(part in {".", ".."} for part in parts):
        raise BuildContextError("文件路径不能包含 . 或 ..")
    return "/".join(parts)


def ensure_git_repo(context: ContainerImageBuildContext) -> Path:
    """确保 Build Context 对应的本地裸 Git 仓库已初始化。

    Args:
        context: 目标 Build Context 模型实例。

    Returns:
        裸 Git 仓库路径。
    """
    if not context.repo_path:
        context.repo_path = str(_repo_root() / f"{context.id}.git")
        context.save(update_fields=["repo_path", "updated_at"])
    repo = Path(context.repo_path)
    if not repo.exists():
        repo.parent.mkdir(parents=True, exist_ok=True)
        _run_git(["init", "--bare", str(repo)], timeout=30)
    return repo


def create_context(*, name: str, description: str = "", default_branch: str = "main", default_dockerfile: str = "Dockerfile", creator=None) -> ContainerImageBuildContext:
    """创建新的 Build Context 记录并分配本地仓库路径。

    Args:
        name: Context 名称。
        description: 描述文本。
        default_branch: 默认分支名。
        default_dockerfile: 默认 Dockerfile 相对路径。
        creator: 创建者用户实例。

    Returns:
        新创建的 ``ContainerImageBuildContext`` 实例。

    Raises:
        BuildContextError: 参数非法或同名 Context 已存在。
    """
    name = normalize_build_context_name(name)
    branch = normalize_branch(default_branch)
    dockerfile = normalize_repo_path(default_dockerfile)
    try:
        with transaction.atomic():
            context = ContainerImageBuildContext.objects.create(
                name=name,
                description=str(description or "")[:4000],
                default_branch=branch,
                default_dockerfile=dockerfile,
                creator=creator,
            )
            context.repo_path = str(_repo_root() / f"{context.id}.git")
            context.save(update_fields=["repo_path", "updated_at"])
        return context
    except IntegrityError as exc:
        raise BuildContextError("同名 Build Context 已存在") from exc


def update_context(context: ContainerImageBuildContext, *, name: str | None = None, description: str | None = None, default_branch: str | None = None, default_dockerfile: str | None = None) -> ContainerImageBuildContext:
    """更新 Build Context 的基础配置字段。

    Args:
        context: 待更新的 Context 模型实例。
        name: 可选新名称。
        description: 可选新描述。
        default_branch: 可选默认分支。
        default_dockerfile: 可选默认 Dockerfile 路径。

    Returns:
        更新后的 ``ContainerImageBuildContext`` 实例。

    Raises:
        BuildContextError: 参数非法或名称冲突。
    """
    if name is not None:
        context.name = normalize_build_context_name(name)
    if description is not None:
        context.description = str(description or "")[:4000]
    if default_branch is not None:
        context.default_branch = normalize_branch(default_branch)
    if default_dockerfile is not None:
        context.default_dockerfile = normalize_repo_path(default_dockerfile)
    try:
        context.save(update_fields=["name", "description", "default_branch", "default_dockerfile", "updated_at"])
    except IntegrityError as exc:
        raise BuildContextError("同名 Build Context 已存在") from exc
    return context


def delete_context(context: ContainerImageBuildContext) -> None:
    """在事务中删除 Build Context，并在提交后清理本地裸仓库。

    Args:
        context: 待删除的 Context 模型实例。
    """
    repo_path = Path(context.repo_path) if context.repo_path else None
    with transaction.atomic():
        context.delete()
        if repo_path:
            transaction.on_commit(lambda repo_path=repo_path: shutil.rmtree(repo_path, ignore_errors=True))


def _context_to_dict(context: ContainerImageBuildContext, *, summary: bool = False) -> dict:
    """将 Build Context 模型序列化为响应字典。

    Args:
        context: 目标 Context 模型实例。
        summary: 是否排除最新版本正文及完整文件清单。

    Returns:
        包含基础信息与最新版本的字典。
    """
    latest = context.latest_version
    return {
        "id": str(context.id),
        "name": context.name,
        "description": context.description,
        "default_branch": context.default_branch,
        "default_dockerfile": context.default_dockerfile,
        "source_type": context.source_type,
        "repo_path": context.repo_path,
        "head_commit": context.head_commit,
        "latest_version_id": str(latest.id) if latest else None,
        "latest_version": _version_to_dict(latest, summary=summary) if latest else None,
        "creator": {
            "id": context.creator.id,
            "user_name": context.creator.userName,
        } if context.creator else None,
        "created_at": context.created_at,
        "updated_at": context.updated_at,
    }


def _version_to_dict(version: ContainerImageBuildContextVersion | None, *, include_url: bool = False, summary: bool = False) -> dict | None:
    """将 Build Context 版本模型序列化为响应字典。

    Args:
        version: 目标版本模型实例，可为 ``None``。
        include_url: 是否为就绪版本附加预签名下载地址。
        summary: 是否排除正文及完整文件清单。

    Returns:
        版本信息字典，输入为空时返回 ``None``。
    """
    if not version:
        return None
    data = {
        "id": str(version.id),
        "context_id": str(version.context_id),
        "version": version.version,
        "source_type": version.source_type,
        "status": version.status,
        "source_object_name": version.source_object_name,
        "object_name": version.object_name,
        "content_sha256": version.content_sha256,
        "size": version.size,
        "branch": version.branch,
        "commit_sha": version.commit_sha,
        "commit_message": version.commit_message,
        "dockerfile": version.dockerfile,
        "error_message": version.error_message,
        "creator": {
            "id": version.creator.id,
            "user_name": version.creator.userName,
        } if version.creator else None,
        "created_at": version.created_at,
        "updated_at": version.updated_at,
    }
    if not summary:
        data["dockerfile_content"] = version.dockerfile_content
        data["manifest"] = version.manifest or {}
    if include_url and version.object_name and version.status == "ready":
        data["context_url"] = get_presigned_url(version.object_name, expires=BUILD_CONTEXT_ARCHIVE_EXPIRES)
    return data


def context_to_dict(context: ContainerImageBuildContext, *, summary: bool = False) -> dict:
    """对外暴露的 Build Context 字典序列化函数。

    Args:
        context: 目标 Context 模型实例。
        summary: 是否排除最新版本正文及完整文件清单。

    Returns:
        序列化后的 Context 字典。
    """
    return _context_to_dict(context, summary=summary)


def version_to_dict(version: ContainerImageBuildContextVersion, *, include_url: bool = False, summary: bool = False) -> dict:
    """对外暴露的 Build Context 版本字典序列化函数。

    Args:
        version: 目标版本模型实例。
        include_url: 是否附加归档下载地址。
        summary: 是否排除正文及完整文件清单。

    Returns:
        序列化后的版本字典。
    """
    return _version_to_dict(version, include_url=include_url, summary=summary) or {}


def prepare_directory_upload(
    context: ContainerImageBuildContext,
    *,
    version: str,
    branch: str | None = None,
    dockerfile: str | None = None,
    commit_message: str = "",
    creator=None,
) -> dict:
    """创建待上传目录版本并签发预签名 PUT 上传地址。

    Args:
        context: 所属 Build Context 实例。
        version: 版本号。
        branch: 目标分支名。
        dockerfile: Dockerfile 相对路径。
        commit_message: 提交说明。
        creator: 操作用户实例。

    Returns:
        包含版本信息、上传地址、对象名与有效期的字典。

    Raises:
        BuildContextError: 版本重名或生成上传地址失败。
    """
    version_name = normalize_version(version)
    branch_name = normalize_branch(branch or context.default_branch)
    dockerfile_path = normalize_repo_path(dockerfile or context.default_dockerfile)
    source_object = f"{BUILD_CONTEXT_ROOT}/{context.id}/uploads/{version_name}-{uuid.uuid4().hex}.tar"
    try:
        with transaction.atomic():
            item = ContainerImageBuildContextVersion.objects.create(
                context=context,
                version=version_name,
                source_type="directory",
                status="pending",
                source_object_name=source_object,
                branch=branch_name,
                dockerfile=dockerfile_path,
                commit_message=(commit_message or f"Upload {version_name}")[:255],
                creator=creator,
            )
    except IntegrityError as exc:
        raise BuildContextError("同名版本已存在") from exc
    upload_url = get_presigned_put_url(source_object, expires=BUILD_CONTEXT_UPLOAD_EXPIRES)
    if not upload_url:
        raise BuildContextError("生成上传地址失败")
    return {
        "version": version_to_dict(item),
        "upload_url": upload_url,
        "object_name": source_object,
        "expires": BUILD_CONTEXT_UPLOAD_EXPIRES,
    }


def create_editor_version(
    context: ContainerImageBuildContext,
    *,
    version: str,
    branch: str | None,
    dockerfile: str,
    dockerfile_content: str,
    commit_message: str = "",
    creator=None,
) -> ContainerImageBuildContextVersion:
    """通过在线编辑 Dockerfile 创建新版本并投递物化任务。

    Args:
        context: 所属 Build Context 实例。
        version: 版本号。
        branch: 目标分支名。
        dockerfile: Dockerfile 相对路径。
        dockerfile_content: Dockerfile 文本内容。
        commit_message: 提交说明。
        creator: 操作用户实例。

    Returns:
        新建的 ``ContainerImageBuildContextVersion`` 实例。

    Raises:
        BuildContextError: 内容过大、路径非法或版本重名。
    """
    content = str(dockerfile_content or "")
    if len(content.encode("utf-8")) > MAX_DOCKERFILE_BYTES:
        raise BuildContextError("Dockerfile 内容过大")
    dockerfile_path = normalize_repo_path(dockerfile or context.default_dockerfile)
    try:
        item = ContainerImageBuildContextVersion.objects.create(
            context=context,
            version=normalize_version(version),
            source_type="editor",
            status="pending",
            branch=normalize_branch(branch or context.default_branch),
            dockerfile=dockerfile_path,
            dockerfile_content=content,
            commit_message=(commit_message or f"Edit {dockerfile_path}")[:255],
            creator=creator,
        )
    except IntegrityError as exc:
        raise BuildContextError("同名版本已存在") from exc
    enqueue_context_version_task(item)
    return item


def create_file_version(
    context: ContainerImageBuildContext,
    *,
    version: str,
    branch: str | None,
    dockerfile: str,
    files: list[dict] | None = None,
    deletions: list[str] | None = None,
    commit_message: str = "",
    creator=None,
) -> ContainerImageBuildContextVersion:
    """基于多文件增改删操作创建新版本并投递物化任务。

    Args:
        context: 所属 Build Context 实例。
        version: 版本号。
        branch: 目标分支名。
        dockerfile: Dockerfile 相对路径。
        files: 待新增或更新的文件字典列表。
        deletions: 待删除的相对路径列表。
        commit_message: 提交说明。
        creator: 操作用户实例。

    Returns:
        新建的 ``ContainerImageBuildContextVersion`` 实例。

    Raises:
        BuildContextError: 涉及 ``.git``、文件过大、无变更或版本重名。
    """
    dockerfile_path = normalize_repo_path(dockerfile or context.default_dockerfile)
    normalized_files: list[dict] = []
    total = 0
    for item in files or []:
        path = normalize_repo_path(item.get("path"))
        if path.startswith(".git/") or path == ".git":
            raise BuildContextError("不能修改 .git 目录")
        content = str(item.get("content") or "")
        size = len(content.encode("utf-8"))
        if size > MAX_TEXT_FILE_BYTES:
            raise BuildContextError("单个文本文件过大")
        total += size
        if total > MAX_EDITOR_COMMIT_BYTES:
            raise BuildContextError("提交内容过大")
        normalized_files.append({"path": path, "content": content})
    normalized_deletions = [normalize_repo_path(path) for path in deletions or []]
    if not normalized_files and not normalized_deletions:
        raise BuildContextError("没有可提交的文件变更")
    try:
        item = ContainerImageBuildContextVersion.objects.create(
            context=context,
            version=normalize_version(version),
            source_type="editor",
            status="pending",
            branch=normalize_branch(branch or context.default_branch),
            dockerfile=dockerfile_path,
            dockerfile_content="",
            commit_message=(commit_message or "Edit build context files")[:255],
            manifest={"pending_files": [{"path": file["path"], "size": len(file["content"].encode("utf-8"))} for file in normalized_files], "pending_deletions": normalized_deletions},
            creator=creator,
        )
    except IntegrityError as exc:
        raise BuildContextError("同名版本已存在") from exc
    item.manifest = {
        **(item.manifest or {}),
        "_editor_files": normalized_files,
    }
    item.save(update_fields=["manifest", "updated_at"])
    enqueue_context_version_task(item)
    return item


def commit_directory_upload(version_obj: ContainerImageBuildContextVersion) -> ContainerImageBuildContextVersion:
    """确认目录归档已上传至 S3 并触发异步物化。

    Args:
        version_obj: 待提交的 Build Context 版本实例。

    Returns:
        更新大小后的版本实例。

    Raises:
        BuildContextError: 版本状态非法或上传归档不存在。
    """
    if version_obj.status != "pending" or not version_obj.source_object_name:
        raise BuildContextError("版本状态不允许提交上传")
    info = get_s3_object_info(version_obj.source_object_name)
    if not info:
        raise BuildContextError("上传归档不存在")
    version_obj.size = int(info.size or 0)
    version_obj.save(update_fields=["size", "updated_at"])
    enqueue_context_version_task(version_obj)
    return version_obj


def enqueue_context_version_task(version_obj: ContainerImageBuildContextVersion, *, idempotency_key: str | None = None) -> bool:
    """将 Build Context 版本物化任务投递到 worker 队列。

    Args:
        version_obj: 目标版本实例。
        idempotency_key: 可选幂等键。

    Returns:
        入队成功返回 ``True``，失败并标记为 failed 后返回 ``False``。
    """
    try:
        from src.apps.workers.task_queue import TaskQueue
        TaskQueue.enqueue(
            "default",
            "container_image.build_context.version",
            {"version_id": str(version_obj.id)},
            idempotency_key=idempotency_key or f"container-image-build-context-version:{version_obj.id}",
        )
        return True
    except Exception as exc:
        version_obj.status = "failed"
        version_obj.error_message = str(exc)[:4000]
        version_obj.save(update_fields=["status", "error_message", "updated_at"])
        return False


class _ArchiveReader(io.RawIOBase):
    """限制归档原始及解压后输入字节与单次读取大小。"""

    def __init__(self, source: BinaryIO, prefix: bytes = b"") -> None:
        super().__init__()
        self.source = source
        self.prefix = prefix
        self.read_bytes = 0

    def readable(self) -> bool:
        """允许缓冲读取。"""
        return True

    def readinto(self, buffer: bytearray | memoryview) -> int:
        """读取不超过固定大小的数据块并检查累计字节。"""
        size = min(len(buffer), ARCHIVE_CHUNK_BYTES)
        if self.prefix:
            data, self.prefix = self.prefix[:size], self.prefix[size:]
        else:
            data = self.source.read(size)
        self.read_bytes += len(data)
        if self.read_bytes > MAX_ARCHIVE_SOURCE_BYTES:
            raise BuildContextError("Build Context 归档大小超出限制")
        buffer[:len(data)] = data
        return len(data)


class _LzmaArchiveReader(io.RawIOBase):
    """以固定大小输出块解码 XZ/LZMA，并限制解码器字典内存。"""

    def __init__(self, source: BinaryIO) -> None:
        super().__init__()
        self.source = source
        self.decoder = self._new_decoder()

    @staticmethod
    def _new_decoder() -> lzma.LZMADecompressor:
        return lzma.LZMADecompressor(format=lzma.FORMAT_AUTO, memlimit=MAX_ARCHIVE_LZMA_MEMORY_BYTES)

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: bytearray | memoryview) -> int:
        size = min(len(buffer), ARCHIVE_CHUNK_BYTES)
        if not size:
            return 0
        while True:
            if self.decoder.eof:
                data = self.decoder.unused_data or self.source.read(ARCHIVE_CHUNK_BYTES)
                if not data:
                    return 0
                self.decoder = self._new_decoder()
            elif self.decoder.needs_input:
                data = self.source.read(ARCHIVE_CHUNK_BYTES)
                if not data:
                    raise BuildContextError("Build Context 压缩归档不完整")
            else:
                data = b""
            try:
                decoded = self.decoder.decompress(data, max_length=size)
            except lzma.LZMAError as exc:
                raise BuildContextError("Build Context LZMA/XZ 归档无效或解码内存超出限制") from exc
            if decoded:
                buffer[:len(decoded)] = decoded
                return len(decoded)


def _is_raw_tar_prefix(prefix: bytes) -> bool:
    """由首个 tar 头校验和识别裸归档，避免把文件名识别成压缩魔数。"""
    if len(prefix) < tarfile.BLOCKSIZE:
        return False
    try:
        tarfile.TarInfo.frombuf(prefix[:tarfile.BLOCKSIZE], tarfile.ENCODING, "surrogateescape")
    except tarfile.EOFHeaderError:
        return True
    except tarfile.HeaderError:
        return False
    return True


class _ArchiveTarInfo(tarfile.TarInfo):
    """限制 tar 元数据扩展内容，避免解析超大 PAX 或 GNU 扩展头。"""

    def _proc_pax(self, tar: tarfile.TarFile) -> tarfile.TarInfo:
        """检查 PAX 扩展头声明大小后按 tarfile 契约解析。"""
        if not 0 <= self.size <= MAX_ARCHIVE_METADATA_BYTES:
            raise BuildContextError("Build Context 归档元数据大小超出限制")
        return super()._proc_pax(tar)

    def _proc_gnulong(self, tar: tarfile.TarFile) -> tarfile.TarInfo:
        """检查 GNU 长文件名扩展头声明大小后解析。"""
        if not 0 <= self.size <= MAX_ARCHIVE_METADATA_BYTES:
            raise BuildContextError("Build Context 归档元数据大小超出限制")
        return super()._proc_gnulong(tar)


class _HashingArchiveWriter:
    """在写临时归档时同步累加摘要，不重新读取归档。"""

    def __init__(self, target: BinaryIO) -> None:
        self.target = target
        self.digest = hashlib.sha256()

    def write(self, data: bytes) -> int:
        """写入归档块并更新其实际字节摘要。"""
        written = self.target.write(data)
        if written != len(data):
            raise OSError("Build Context 归档写入不完整")
        self.digest.update(data)
        return written


def _safe_extract_tar(archive: tarfile.TarFile, dest: Path) -> list[dict]:
    """安全解压 tar 归档并校验路径、文件数与总大小上限。

    Args:
        archive: 打开的 ``TarFile`` 对象。
        dest: 解压目标目录。

    Returns:
        解压后的文件清单列表。

    Raises:
        BuildContextError: 超出限制、路径非法或归档为空。
    """
    manifest: list[dict] = []
    total = 0
    raw_payload_bytes = 0
    member_count = 0
    while (member := archive.next()) is not None:
        member_count += 1
        if member_count > MAX_ARCHIVE_MEMBERS or member.size < 0:
            raise BuildContextError("Build Context 文件数量或大小超出限制")
        raw_payload_bytes += member.size
        if raw_payload_bytes > MAX_ARCHIVE_SOURCE_BYTES:
            raise BuildContextError("Build Context 归档大小超出限制")
        archive.members.clear()
        if not member.isfile():
            continue
        path = normalize_repo_path(member.name)
        if path.startswith(".git/") or path == ".git":
            continue
        total += int(member.size or 0)
        if len(manifest) >= MAX_REPO_FILES or total > MAX_REPO_BYTES:
            raise BuildContextError("Build Context 文件数量或大小超出限制")
        target = dest / path
        target.parent.mkdir(parents=True, exist_ok=True)
        source = archive.extractfile(member)
        if source is None:
            continue
        with source, target.open("wb") as out:
            shutil.copyfileobj(source, out, length=ARCHIVE_CHUNK_BYTES)
        manifest.append({"path": path, "size": int(member.size or 0)})
    if not manifest:
        raise BuildContextError("Build Context 归档为空")
    return manifest


def _extract_directory_source(object_name: str, worktree: Path) -> list[dict]:
    """从对象存储顺序解包源目录并在任意结果下释放连接。"""
    from src.util.s3Utils import get_s3_client, get_s3_bucket

    response = get_s3_client().get_object(get_s3_bucket(), object_name)
    try:
        _clear_worktree_content(worktree)
        with ExitStack() as stack:
            encoded = stack.enter_context(io.BufferedReader(_ArchiveReader(response), buffer_size=ARCHIVE_CHUNK_BYTES))
            prefix = encoded.read(tarfile.BLOCKSIZE)
            source = stack.enter_context(io.BufferedReader(_ArchiveReader(encoded, prefix), buffer_size=ARCHIVE_CHUNK_BYTES))
            decoded = source
            if not _is_raw_tar_prefix(prefix):
                if prefix.startswith(b"\x1f\x8b\x08"):
                    decoded = stack.enter_context(gzip.GzipFile(fileobj=source, mode="rb"))
                elif prefix.startswith(b"BZh"):
                    decoded = stack.enter_context(bz2.BZ2File(source, mode="rb"))
                else:
                    decoded = stack.enter_context(_LzmaArchiveReader(source))
            archive = stack.enter_context(tarfile.open(
                fileobj=_ArchiveReader(decoded),
                mode="r|",
                bufsize=ARCHIVE_CHUNK_BYTES,
                tarinfo=_ArchiveTarInfo,
            ))
            return _safe_extract_tar(archive, worktree)
    finally:
        try:
            response.close()
        finally:
            response.release_conn()


def _clear_worktree_content(worktree: Path) -> None:
    """清空工作树中除 ``.git`` 外的全部文件与目录。

    Args:
        worktree: Git 工作树路径。
    """
    for item in worktree.iterdir():
        if item.name == ".git":
            continue
        if item.is_dir():
            shutil.rmtree(item)
        else:
            item.unlink(missing_ok=True)


def _copy_repo_to_worktree(repo: Path, branch: str, worktree: Path) -> None:
    """从裸仓库检出指定分支到临时工作树，空仓库时初始化新分支。

    Args:
        repo: 裸 Git 仓库路径。
        branch: 目标分支名。
        worktree: 临时工作树目录。
    """
    if any(repo.iterdir()):
        try:
            _run_git(["clone", str(repo), str(worktree)], timeout=120)
            try:
                _run_git(["checkout", branch], cwd=worktree, timeout=30)
            except BuildContextError:
                _run_git(["checkout", "-B", branch], cwd=worktree, timeout=30)
            return
        except BuildContextError:
            pass
    worktree.mkdir(parents=True, exist_ok=True)
    _run_git(["init"], cwd=worktree, timeout=30)
    _run_git(["remote", "add", "origin", str(repo)], cwd=worktree, timeout=30)
    _run_git(["checkout", "-B", branch], cwd=worktree, timeout=30)


def _export_repo_ref(repo: Path, ref: str, worktree: Path) -> bool:
    """将裸仓库中的指定引用检出到临时工作树。

    Args:
        repo: 裸 Git 仓库路径。
        ref: 分支、标签或提交引用。
        worktree: 临时工作树目录。

    Returns:
        检出是否成功。
    """
    ref_value = str(ref or "").strip()
    if not ref_value:
        return False
    try:
        _run_git(["clone", str(repo), str(worktree)], timeout=120)
        _run_git(["checkout", ref_value], cwd=worktree, timeout=30)
        return True
    except BuildContextError:
        shutil.rmtree(worktree, ignore_errors=True)
        return False


def _commit_worktree(worktree: Path, branch: str, message: str) -> str:
    """提交工作树变更并推送至本地裸仓库的目标分支。

    Args:
        worktree: Git 工作树目录。
        branch: 推送目标分支名。
        message: Git 提交说明。

    Returns:
        提交后的 ``HEAD`` SHA 字符串。
    """
    _run_git(["config", "user.email", "container-image@tenon.local"], cwd=worktree)
    _run_git(["config", "user.name", "Tenon Container Image"], cwd=worktree)
    _run_git(["add", "-A"], cwd=worktree, timeout=120)
    status = _run_git(["status", "--porcelain"], cwd=worktree)
    if status:
        _run_git(["commit", "-m", message or "Update build context"], cwd=worktree, timeout=120)
    commit_sha = _run_git(["rev-parse", "HEAD"], cwd=worktree)
    _run_git(["push", "-u", "origin", f"HEAD:{branch}"], cwd=worktree, timeout=120)
    return commit_sha


def _archive_worktree(worktree: Path, object_name: str) -> tuple[int, str]:
    """将工作树（排除 ``.git``）打包为 tar 并上传至对象存储。

    Args:
        worktree: Git 工作树目录。
        object_name: S3 目标对象键名。

    Returns:
        ``(archive_size, sha256_hex)`` 二元组。

    Raises:
        BuildContextError: 上传归档失败。
    """
    with tempfile.NamedTemporaryFile(suffix=".tar", delete=False) as tmp:
        tmp_path = Path(tmp.name)
    try:
        with tmp_path.open("wb") as target:
            writer = _HashingArchiveWriter(target)
            with tarfile.open(fileobj=writer, mode="w|", bufsize=ARCHIVE_CHUNK_BYTES) as archive:
                for root, dirs, files in os.walk(worktree):
                    dirs[:] = [item for item in dirs if item != ".git"]
                    for name in files:
                        path = Path(root) / name
                        rel = path.relative_to(worktree)
                        archive.add(path, arcname=str(rel))
        size = tmp_path.stat().st_size
        digest = writer.digest.hexdigest()
        if not upload_file_to_s3(str(tmp_path), object_name, content_type="application/x-tar"):
            raise BuildContextError("上传 Build Context 归档失败")
        return size, digest
    finally:
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception as exc:
            Log.warning(f"清理临时 Build Context 归档失败 path={tmp_path}: {exc}")


def _read_dockerfile(worktree: Path, dockerfile: str) -> str:
    """安全读取工作树中不超过大小上限的 UTF-8 Dockerfile 文本。

    Args:
        worktree: Git 工作树目录。
        dockerfile: Dockerfile 相对路径。

    Returns:
        Dockerfile 文本；不存在、过大或非 UTF-8 时返回空字符串。
    """
    try:
        with (worktree / dockerfile).open("rb") as source:
            data = source.read(MAX_DOCKERFILE_BYTES + 1)
    except FileNotFoundError:
        return ""
    if len(data) > MAX_DOCKERFILE_BYTES:
        return ""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return ""


def _collect_text_cache(worktree: Path, manifest: list[dict]) -> dict:
    """收集小体积 UTF-8 文本文件内容缓存以支持在线查看编辑。

    Args:
        worktree: Git 工作树目录。
        manifest: 文件清单列表。

    Returns:
        以相对路径为键、文本内容为值的字典。
    """
    cache: dict[str, str] = {}
    total = 0
    for item in manifest:
        path = str(item.get("path") or "")
        if not path:
            continue
        try:
            safe_path = normalize_repo_path(path)
        except BuildContextError:
            continue
        target = worktree / safe_path
        try:
            size = target.stat().st_size
        except FileNotFoundError:
            continue
        if size > MAX_TEXT_CACHE_FILE_BYTES or total + size > MAX_TEXT_CACHE_TOTAL_BYTES:
            continue
        try:
            content = target.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        cache[safe_path] = content
        total += size
    return cache


def materialize_context_version(version_id: str) -> dict:
    """将待处理的 Build Context 版本提交至 Git 仓库并生成归档快照。

    Args:
        version_id: 目标版本 ID。

    Returns:
        包含 ``success`` 标记、``version_id`` 以及提交 SHA 或错误信息的字典。
    """
    version_obj = ContainerImageBuildContextVersion.objects.select_related("context").filter(id=version_id).first()
    if not version_obj:
        return {"success": False, "error": "version not found"}
    context = version_obj.context
    repo = ensure_git_repo(context)
    work_parent = Path(tempfile.mkdtemp(prefix="sm-build-context-"))
    worktree = work_parent / "worktree"
    try:
        _copy_repo_to_worktree(repo, version_obj.branch, worktree)
        if version_obj.source_type == "directory":
            manifest = _extract_directory_source(version_obj.source_object_name, worktree)
        elif version_obj.source_type == "editor":
            editor_files = (version_obj.manifest or {}).get("_editor_files") or []
            pending_deletions = (version_obj.manifest or {}).get("pending_deletions") or []
            if editor_files:
                manifest = []
                for item in editor_files:
                    path = normalize_repo_path(item.get("path"))
                    target = worktree / path
                    target.parent.mkdir(parents=True, exist_ok=True)
                    content = str(item.get("content") or "")
                    target.write_text(content, encoding="utf-8")
                    manifest.append({"path": path, "size": len(content.encode("utf-8"))})
                for path in pending_deletions:
                    try:
                        (worktree / normalize_repo_path(path)).unlink(missing_ok=True)
                    except IsADirectoryError:
                        shutil.rmtree(worktree / normalize_repo_path(path), ignore_errors=True)
            else:
                target = worktree / version_obj.dockerfile
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(version_obj.dockerfile_content or "", encoding="utf-8")
                manifest = [{"path": version_obj.dockerfile, "size": len((version_obj.dockerfile_content or "").encode("utf-8"))}]
        else:
            raise BuildContextError("暂不支持该来源类型")

        commit_sha = _commit_worktree(worktree, version_obj.branch, version_obj.commit_message)
        archive_object = f"{BUILD_CONTEXT_ROOT}/{context.id}/archives/{commit_sha}.tar"
        size, digest = _archive_worktree(worktree, archive_object)
        version_obj.status = "ready"
        version_obj.object_name = archive_object
        version_obj.commit_sha = commit_sha
        version_obj.content_sha256 = digest
        version_obj.size = size
        version_obj.dockerfile_content = _read_dockerfile(worktree, version_obj.dockerfile)
        version_obj.manifest = {
            "files": manifest,
            "files_count": len(manifest),
            "text_files": _collect_text_cache(worktree, manifest),
        }
        version_obj.error_message = ""
        version_obj.save(update_fields=[
            "status",
            "object_name",
            "commit_sha",
            "content_sha256",
            "size",
            "dockerfile_content",
            "manifest",
            "error_message",
            "updated_at",
        ])
        context.latest_version = version_obj
        context.head_commit = commit_sha
        context.source_type = version_obj.source_type
        context.save(update_fields=["latest_version", "head_commit", "source_type", "updated_at"])
        return {"success": True, "version_id": str(version_obj.id), "commit_sha": commit_sha}
    except Exception as exc:
        Log.error(f"Build Context 版本物化失败: {version_id}: {exc}")
        version_obj.status = "failed"
        version_obj.error_message = str(exc)[:4000]
        version_obj.save(update_fields=["status", "error_message", "updated_at"])
        return {"success": False, "version_id": str(version_obj.id), "error": str(exc)}
    finally:
        shutil.rmtree(work_parent, ignore_errors=True)


def get_build_context_url(version_obj: ContainerImageBuildContextVersion) -> str:
    """构建上下文下载地址（Docker 构建客户端 / 节点消费）。

    降级模式的票据代理 URL 是站内相对路径，浏览器展示可解析，但构建
    客户端是本地/节点进程无法解析面，须绝对化后再下发。

    Args:
        version_obj: 已就绪的 Build Context 版本实例。

    Returns:
        绝对化后的归档下载地址。

    Raises:
        BuildContextError: 版本未就绪或生成下载地址失败。
    """
    if version_obj.status != "ready" or not version_obj.object_name:
        raise BuildContextError("Build Context 版本尚不可用")
    url = get_presigned_url(version_obj.object_name, expires=BUILD_CONTEXT_ARCHIVE_EXPIRES)
    if not url:
        raise BuildContextError("生成 Build Context 下载地址失败")
    return absolute_url(url) or url


def list_context_files(context: ContainerImageBuildContext, *, ref: str | None = None) -> dict:
    """列出指定引用对应的 Build Context 文件清单。

    Args:
        context: 目标 Build Context 实例。
        ref: 可选版本号、分支、提交 SHA 或版本 ID。

    Returns:
        包含实际引用名与有序文件列表的字典。
    """
    ref_value = str(ref or "").strip()
    version_obj = _resolve_context_version_for_ref(context, ref_value)
    if not version_obj:
        return {"ref": ref_value or context.default_branch, "files": []}
    files = []
    for item in (version_obj.manifest or {}).get("files") or []:
        path = str(item.get("path") or "")
        if not path:
            continue
        files.append({
            "path": path,
            "name": path.rsplit("/", 1)[-1],
            "size": int(item.get("size") or 0),
            "type": "file",
        })
    files.sort(key=lambda item: item["path"])
    return {"ref": ref_value or version_obj.version, "files": files}


def read_context_file(context: ContainerImageBuildContext, *, path: str, ref: str | None = None) -> dict:
    """读取指定引用下缓存的 UTF-8 文本文件内容。

    Args:
        context: 目标 Build Context 实例。
        path: 仓库内文件相对路径。
        ref: 可选版本引用。

    Returns:
        包含 ``ref``、``path`` 与 ``content`` 的字典。

    Raises:
        BuildContextError: 引用不存在或文件不可在线读取。
    """
    ref_value = str(ref or "").strip()
    safe_path = normalize_repo_path(path)
    version_obj = _resolve_context_version_for_ref(context, ref_value)
    if not version_obj:
        raise BuildContextError("Git 引用不存在或仓库为空")
    if safe_path == normalize_repo_path(version_obj.dockerfile) and version_obj.dockerfile_content:
        return {"ref": ref_value or version_obj.version, "path": safe_path, "content": version_obj.dockerfile_content}
    text_files = (version_obj.manifest or {}).get("text_files") or {}
    if safe_path in text_files:
        return {"ref": ref_value or version_obj.version, "path": safe_path, "content": str(text_files[safe_path] or "")}
    raise BuildContextError("该文件不是可在线编辑的UTF-8文本，或文件过大未缓存")


def _resolve_context_version_for_ref(context: ContainerImageBuildContext, ref: str | None) -> ContainerImageBuildContextVersion | None:
    """根据引用解析对应的就绪版本，未匹配时回退最新版本。

    Args:
        context: 目标 Build Context 实例。
        ref: 可选版本引用字符串。

    Returns:
        匹配的就绪版本实例，不存在时返回 ``None``。
    """
    value = str(ref or "").strip()
    queryset = context.versions.filter(status="ready").order_by("-created_at")
    if value:
        matched = queryset.filter(Q_version_ref(value)).first()
        if matched:
            return matched
    return context.latest_version if context.latest_version and context.latest_version.status == "ready" else queryset.first()


def Q_version_ref(value: str):
    """构造用于按版本号、分支、提交 SHA 或 ID 检索版本的 Django ``Q`` 对象。

    Args:
        value: 待匹配的引用字符串。

    Returns:
        Django ``Q`` 查询表达式。
    """
    from django.db.models import Q
    query = Q(version=value) | Q(branch=value) | Q(commit_sha=value)
    if len(value) >= 7:
        query |= Q(commit_sha__startswith=value)
    try:
        query |= Q(id=uuid.UUID(value))
    except (TypeError, ValueError):
        pass
    return query
