"""会话工作区（按会话的虚拟文件系统）服务。

Agent 在执行"完成任务并打包给我"这类任务时，需要一块按会话隔离的
scratch 空间：写中间产物、组织目录、最后打包或签临时下载链接交给用户。

存储模型：**目录树活在对象存储的键前缀里，数据库只存文件元数据**。

- 对象键形如 ``agent-workspace/{user_id}/sessions/{session_id}/{虚拟路径}``；
  目录就是前缀（S3 的 delimiter 列目录语义），数据库不存任何目录行——
  目录数量随任务无限增长也不会撑爆数据库。
- 文件元数据复用 `AgentArtifact`（配额、TTL 清理、下载票据、工作区面板
  全部沿用既有链路），行数受用户配额天然约束。
- 空目录用零字节占位对象（键以 `/` 结尾，S3 惯例）表达；`mkdir` 显式
  创建，写入文件时父目录天然由前缀语义成立。

安全边界：路径穿透在这里被挡死。所有对象键只由 `normalize_vfs_path()`
净化后的路径拼装——`..`/`.` 段直接拒绝、反斜杠归一为 `/`、控制字符
替换、深度与长度封顶；原始用户输入永远不进任何对象存储调用。

事务口径沿用 `services.artifacts` 的既定模式：**先提交数据库状态，
再处理对象存储；对象失败只记录，不影响已提交的状态**。覆写场景相反
（对象先原子替换，再更新行），保证失败时至少一边是完整状态。
"""
from __future__ import annotations

import hashlib
import mimetypes
import os
import re
import shutil
import tarfile
import tempfile
import zipfile
from collections.abc import Callable

from django.db import IntegrityError, transaction

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentArtifact, AgentSession
from src.apps.agent.repositories.artifacts import (
    ACTIVE_STATUSES,
    MAX_ARTIFACT_BYTES,
    MAX_USER_ARTIFACT_BYTES,
    session_workspace_prefix,
)
from src.apps.agent.services.artifacts import (
    DOWNLOAD_URL_EXPIRES_SECONDS,
    ArtifactValidationError,
    artifact_payload,
    delete_object,
    delete_upload,
    enforce_quota,
    normalize_content_type,
    sanitize_file_name,
    validate_size,
)
from src.util import s3Utils
from src.util.logger import Log


#: 会话内路径的最大层级数。
MAX_VFS_PATH_DEPTH = 16
#: 会话内路径的最大长度（含文件名）。
MAX_VFS_PATH_LENGTH = 255
#: 单段（目录名/文件名）的最大长度。
MAX_VFS_NAME_LENGTH = 255
#: 列目录的单次条目上限。
MAX_LIST_ENTRIES = 500
#: 一次打包/移动允许的来源路径数上限。
MAX_PACK_SOURCES = 50
#: 打包容器的成员文件数上限。
MAX_PACK_MEMBERS = 500
#: 打包输入的总字节上限（容器本身也不能超过单文件上限）。
MAX_PACK_INPUT_BYTES = MAX_ARTIFACT_BYTES
#: 支持的打包格式。
ARCHIVE_FORMATS = ("zip", "tar.gz")
#: 打包格式对应的归一内容类型（必须在 artifacts.ALLOWED_CONTENT_TYPES 内）。
ARCHIVE_CONTENT_TYPES = {"zip": "application/zip", "tar.gz": "application/gzip"}
#: 文本编辑（edit）可处理的文件大小上限；超过时建议整文件 replace。
MAX_EDITABLE_FILE_BYTES = 8 * 1024 * 1024
#: 单条替换片段（old_text/new_text）的长度上限。
MAX_EDIT_FRAGMENT_CHARS = 1024 * 1024
#: 内容搜索的单文件大小上限（更大的文件跳过并计数）。
MAX_SEARCH_FILE_BYTES = 8 * 1024 * 1024
#: 内容搜索的扫描总字节上限（超出后停止并标记截断）。
MAX_SEARCH_TOTAL_BYTES = 64 * 1024 * 1024
#: 内容搜索返回的匹配行数上限（含上下文行）。
MAX_SEARCH_MATCHES = 500
#: 内容搜索的单行长度上限（超长行跳过，避免病态回溯卡死）。
MAX_SEARCH_LINE_CHARS = 100_000
#: 结果行（含上下文）的最大展示长度。
MAX_SEARCH_LINE_DISPLAY = 400
#: 上下文行数上限。
MAX_SEARCH_CONTEXT_LINES = 5
#: glob/搜索允许扫过的文件数上限。
MAX_SEARCH_FILES = 200

#: 目录占位对象的固定内容类型。
_DIR_MARKER_CONTENT_TYPE = "application/octet-stream"
#: 需要替换成下划线的字符：控制字符与 Windows 保留字符。
_UNSAFE_CHARS = re.compile(r"[\x00-\x1f\x7f<>:\"|?*]")
#: 对象键的 UTF-8 字节上限（S3 键上限 1024B，留出余量；路径按字符数封顶
#: 不够——CJK/emoji 每字符最多 4 字节，255 个 CJK 字符就超限）。
_KEY_BYTE_LIMIT = 900
#: 搜索正则的嵌套量词特征（如 (a+)+、(.*)* ）：逐行匹配下仍是指数回溯。
_NESTED_QUANTIFIER = re.compile(r"\([^()]*[+*][^()]*\)[+*{]")


def normalize_vfs_path(value: object, *, allow_root: bool = True) -> str:
    """把用户输入净化成会话内的安全相对路径。

    规则：
    - 反斜杠归一为 `/`，绝对路径的前导 `/` 剥离（键总是挂在前缀下，相对
      化后没有逃逸面）；
    - `.` 与 `..` 段**直接拒绝**（拒绝而不是解析消解：显式报错能让调用方
      意识到输入有问题，静默改写反而掩盖攻击意图）；
    - 控制字符与 Windows 保留字符替换为 `_`，空段剔除；
    - 深度、单段长度、总长封顶。

    Args:
        value: 原始路径输入。
        allow_root: 是否允许根目录（空路径）。

    Returns:
        str：净化后的相对路径；根目录为空串。

    Raises:
        ArtifactValidationError: 路径越界（含穿透尝试）时抛出。
    """
    raw = str(value or "").replace("\\", "/").strip().strip("/")
    segments = [seg for seg in raw.split("/") if seg]
    if not segments:
        if allow_root:
            return ""
        raise ArtifactValidationError("路径不能为空")
    cleaned: list[str] = []
    for segment in segments:
        if segment in {".", ".."}:
            raise ArtifactValidationError(f"路径段 {segment!r} 不允许：拒绝相对路径穿越")
        segment = _UNSAFE_CHARS.sub("_", segment).strip()
        if not segment:
            raise ArtifactValidationError("路径段不能只包含空白或控制字符")
        if len(segment) > MAX_VFS_NAME_LENGTH:
            raise ArtifactValidationError(f"路径段过长（上限 {MAX_VFS_NAME_LENGTH} 字符）")
        cleaned.append(segment)
    if len(cleaned) > MAX_VFS_PATH_DEPTH:
        raise ArtifactValidationError(f"路径层级过深（上限 {MAX_VFS_PATH_DEPTH} 层）")
    path = "/".join(cleaned)
    if len(path) > MAX_VFS_PATH_LENGTH:
        raise ArtifactValidationError(f"路径过长（上限 {MAX_VFS_PATH_LENGTH} 字符）")
    return path


def split_vfs_name(path: str) -> str:
    """取路径的最后一段作为文件名（在已净化的路径上调用）。"""
    return path.rsplit("/", 1)[-1]


def guess_content_type(file_name: str) -> str:
    """按扩展名猜测归一后的内容类型；未知类型降级为二进制流。"""
    guessed, _ = mimetypes.guess_type(file_name.lower())
    return normalize_content_type(guessed or "")


def open_workspace_session(user, session_id: object) -> AgentSession:
    """取当前用户名下处于打开状态的会话；工作区操作只对它会放行。

    Raises:
        ArtifactValidationError: 会话不存在、不属于当前用户或已关闭时抛出。
    """
    try:
        session = repo.get_session(user, session_id)
    except repo.NotFound as error:
        raise ArtifactValidationError("会话不存在或不可用") from error
    if session.state != "open":
        raise ArtifactValidationError("会话不存在或不可用")
    return session


def session_object_key(user_id: int, session_id: int, path: str) -> str:
    """会话内文件的对象键：工作区前缀 + 净化后的会话内路径。"""
    return f"{session_workspace_prefix(int(user_id), int(session_id))}{path}"


def ensure_object_key_fits(user_id: int, session_id: int, path: str) -> None:
    """校验拼装后的对象键不超存储字节上限（超限会直接上传失败）。

    Raises:
        ArtifactValidationError: 键字节超限时抛出。
    """
    key_bytes = len(session_object_key(int(user_id), int(session_id), path).encode("utf-8"))
    if key_bytes > _KEY_BYTE_LIMIT:
        raise ArtifactValidationError(
            "路径过长（对象键超出存储字节上限），请缩短文件名或目录层级",
        )


def _storage_entries(prefix: str, *, recursive: bool = False, max_objects: int = 1000) -> list[dict[str, object]]:
    """列对象；对象存储不可用统一转成业务错误。"""
    entries = s3Utils.list_s3_objects(prefix, recursive=recursive, max_objects=max_objects)
    if entries is None:
        raise ArtifactValidationError("对象存储不可用")
    return entries


def _presigned_download_url(object_key: str) -> str:
    """签发短期下载链接；失败返回空串（由调用方提示）。"""
    url = s3Utils.get_presigned_url(object_key, expires=DOWNLOAD_URL_EXPIRES_SECONDS)
    return str(url or "")


def is_directory(session: AgentSession, path: str) -> bool:
    """判断会话内某路径是否为目录（前缀下有任何对象，或占位对象存在）。

    根目录恒为目录。注意：对象存储整体不可用时会按"不是目录"处理；
    对外报错的入口（列目录/glob/搜索）应先用 `_reject_missing_directory`
    区分存储故障，避免把故障误报成"目录不存在"。
    """
    if not path:
        return True
    prefix = session_workspace_prefix(int(session.user_id), int(session.pk))
    entries = s3Utils.list_s3_objects(f"{prefix}{path}/", recursive=False, max_objects=1)
    if entries:
        return True
    return bool(s3Utils.file_exists_in_s3(f"{prefix}{path}/"))


def _reject_missing_directory(session: AgentSession, path: str) -> None:
    """目录缺失时统一报错；存储不可用时优先报存储错误（误导排障最伤人）。

    Raises:
        ArtifactValidationError: 存储不可用或目录确实不存在时抛出。
    """
    prefix = session_workspace_prefix(int(session.user_id), int(session.pk))
    entries = s3Utils.list_s3_objects(f"{prefix}{path}/", recursive=False, max_objects=1)
    if entries is None:
        raise ArtifactValidationError("对象存储不可用")
    raise ArtifactValidationError(f"目录不存在或不是目录: {path}")


def find_workspace_file(user, session: AgentSession, path: str) -> AgentArtifact | None:
    """按会话内路径取有效文件元数据行。"""
    return repo.find_session_file(user, int(session.pk), path)


def _store_artifact(
    user,
    session: AgentSession,
    path: str,
    *,
    size_bytes: int,
    sha256: str,
    content_type: str,
    upload: Callable[[str], bool],
) -> AgentArtifact:
    """把内容写入会话工作区并落一条可用产物。

    `upload(object_key) -> bool` 由调用方提供（字节直传或本地文件上传）。
    覆写先传对象（原子替换，失败则旧内容完好），新建先建行（失败留
    failed 行由 TTL 清理），两条路都保证"数据库与对象至少一边是完整状态"。
    """
    object_key = session_object_key(int(user.pk), int(session.pk), path)
    ensure_object_key_fits(int(user.pk), int(session.pk), path)
    existing = find_workspace_file(user, session, path)

    if existing is not None:
        # 覆写：配额按"替换前后差额"校验；对象先原子替换，成功才更新行。
        used = repo.total_active_bytes(user)
        if used - int(existing.size_bytes or 0) + int(size_bytes) > MAX_USER_ARTIFACT_BYTES:
            raise ArtifactValidationError("临时工作区容量不足，单用户上限为 2 GB")
        if not upload(object_key):
            raise ArtifactValidationError("对象存储不可用，写入失败")
        try:
            return repo.update_artifact_content(
                existing.pk,
                expected_version=int(existing.version or 1),
                size_bytes=int(size_bytes),
                sha256=sha256,
                content_type=content_type,
            )
        except repo.VersionConflict as error:
            # 对象已是新内容、行版本却变了：让调用方明确重读，而不是拿着
            # 过期指纹继续操作。窗口极小（上传期间恰有并发写），下次覆盖
            # 会把行的元数据对齐。
            raise ArtifactValidationError(
                "文件在替换期间被并发更新，请重新读取（read）后再试",
            ) from error

    enforce_quota(user, int(size_bytes))
    # 外层 atomic 保证 create 的唯一约束冲突只回滚到 savepoint——否则
    # IntegrityError 会中止整个事务，连"查失败行并退役"的补救都做不了
    # （测试环境与生产都一样）。块内全部是纯 DB 操作，无外部副作用。
    with transaction.atomic():
        artifact = _create_artifact_or_retire(
            user, session, path, size_bytes=size_bytes, content_type=content_type, object_key=object_key,
        )

    if not upload(artifact.object_key):
        # 上传失败：留 failed 行（TTL 清理兜底），不留僵尸 pending 行。
        try:
            repo.transition_artifact(
                artifact.pk,
                expected_version=int(artifact.version or 1),
                status="failed",
            )
        except (repo.NotFound, repo.VersionConflict):
            Log.warning(f"[Agent] 工作区写入失败后标记产物失败异常 uuid={artifact.artifact_uuid}")
        raise ArtifactValidationError("对象存储不可用，写入失败")

    return repo.transition_artifact(
        artifact.pk,
        expected_version=int(artifact.version or 1),
        status="ready",
        sha256=sha256,
    )


def _artifact_with_link(artifact: AgentArtifact) -> dict[str, object]:
    """产物载荷 + 短期签名下载链接（链接签发失败给空串）。"""
    payload = artifact_payload(artifact)
    payload["download_url"] = _presigned_download_url(artifact.object_key)
    payload["download_url_expires_seconds"] = DOWNLOAD_URL_EXPIRES_SECONDS
    return payload


def _sha256_of_bytes(data: bytes) -> str:
    """计算字节内容的 SHA-256。"""
    return hashlib.sha256(data).hexdigest()


def _create_artifact_or_retire(
    user,
    session: AgentSession,
    path: str,
    *,
    size_bytes: int,
    content_type: str,
    object_key: str,
) -> AgentArtifact:
    """建产物行；唯一约束冲突时退役同路径失败行后重试一次。

    (session, virtual_path) 唯一约束兜底并发同名写入；同路径此前上传
    失败留下的 failed 行同样会占住约束——把它退役后重试，否则存储故障
    会"投毒"该路径：之后永远建不回这个文件。

    Raises:
        ArtifactValidationError: ready/pending 行占位（真同名）时抛出。
    """
    try:
        with transaction.atomic():
            return repo.create_artifact(
                user,
                file_name=sanitize_file_name(split_vfs_name(path)),
                content_type=content_type,
                size_bytes=int(size_bytes),
                session_id=int(session.pk),
                object_key=object_key,
                virtual_path=path,
            )
    except IntegrityError as first_error:
        if not _retire_stale_rows(user, session, path):
            raise ArtifactValidationError("同名文件已存在") from first_error
        try:
            with transaction.atomic():
                return repo.create_artifact(
                    user,
                    file_name=sanitize_file_name(split_vfs_name(path)),
                    content_type=content_type,
                    size_bytes=int(size_bytes),
                    session_id=int(session.pk),
                    object_key=object_key,
                    virtual_path=path,
                )
        except IntegrityError as error:
            raise ArtifactValidationError("同名文件已存在") from error


def _retire_stale_rows(user, session: AgentSession, path: str) -> bool:
    """删除同路径的全部非有效产物行（failed/expired/deleted），给重建让路。

    `object_key` 全局唯一，而非有效行照样占着键：上传失败留下的 failed
    行、TTL 过期后保留的 expired 行、用户删除后转 deleted 的行，都会让
    "重建同路径文件"撞键失败。非有效行没有可用内容也没有审计价值
    （操作记录在审计日志里），直接删行。

    Returns:
        bool：是否确实删了行；False 表示占位的是 pending/ready 行（真同名），
        调用方按同名冲突收场。
    """
    stale = AgentArtifact.objects.filter(
        user=user,
        session_id=int(session.pk),
        virtual_path=path,
    ).exclude(status__in=("pending", "ready"))
    if not stale.exists():
        return False
    stale.delete()
    return True


def _sha256_of_file(path: str) -> str:
    """流式计算本地文件 SHA-256（打包产物可能很大，不能整读进内存）。"""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _download_object_to_file(object_key: str, dest_path: str) -> None:
    """把对象存储里的对象流式下载到本地临时文件。

    Raises:
        ArtifactValidationError: 下载失败时抛出。
    """
    try:
        client = s3Utils.get_s3_client()
        bucket = s3Utils.get_s3_bucket()
        with client.get_object(bucket, object_key) as response:
            with open(dest_path, "wb") as handle:
                for chunk in iter(lambda: response.read(1024 * 1024), b""):
                    handle.write(chunk)
    except Exception as error:  # noqa: BLE001 - 存储下载失败统一转业务错误
        Log.warning(f"[Agent] 打包下载对象失败 key={object_key}: {error}")
        raise ArtifactValidationError("对象存储不可用，打包失败") from error


def _download_object_to_bytes(object_key: str, cap: int) -> bytes:
    """把对象最多 `cap` 字节拉进内存（编辑场景整文需要）。

    Raises:
        ArtifactValidationError: 下载失败时抛出。
    """
    try:
        client = s3Utils.get_s3_client()
        bucket = s3Utils.get_s3_bucket()
        with client.get_object(bucket, object_key) as response:
            return bytes(response.read(cap + 1))
    except Exception as error:  # noqa: BLE001 - 存储下载失败统一转业务错误
        Log.warning(f"[Agent] 编辑拉取对象失败 key={object_key}: {error}")
        raise ArtifactValidationError("对象存储不可用，编辑失败") from error


def make_directory(user, session_id: object, path: str) -> dict[str, object]:
    """创建目录（显式空目录；父目录由前缀语义天然成立）。

    重复创建是幂等的；同名文件已存在时报错。

    Returns:
        dict[str, object]：含 `path` 与 `created`。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path, allow_root=False)
    ensure_object_key_fits(int(user.pk), int(session.pk), normalized)
    if find_workspace_file(user, session, normalized) is not None:
        raise ArtifactValidationError(f"同名文件已存在，无法创建目录: {normalized}")
    if is_directory(session, normalized):
        return {"path": normalized, "created": False}
    marker_key = f"{session_workspace_prefix(int(user.pk), int(session.pk))}{normalized}/"
    if not s3Utils.upload_bytes_to_s3(b"", marker_key, _DIR_MARKER_CONTENT_TYPE):
        raise ArtifactValidationError("对象存储不可用，创建目录失败")
    return {"path": normalized, "created": True}


def list_directory(user, session_id: object, path: str = "/") -> dict[str, object]:
    """列出某目录的**直接子项**（目录在前、文件在后，按名排序）。

    Returns:
        dict[str, object]：含 `path`、`entries`（`dir|file` 类型 + 名称、路径、大小等）与
        `truncated`。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path)
    if normalized and not is_directory(session, normalized):
        _reject_missing_directory(session, normalized)

    prefix = session_workspace_prefix(int(user.pk), int(session.pk))
    base = f"{prefix}{normalized}/" if normalized else prefix
    raw_entries = _storage_entries(base, recursive=False, max_objects=MAX_LIST_ENTRIES + 1)
    truncated = len(raw_entries) > MAX_LIST_ENTRIES
    raw_entries = raw_entries[:MAX_LIST_ENTRIES]

    rows = {
        item.object_key: item
        for item in repo.list_session_files_under_prefix(
            user, int(session.pk), normalized, limit=MAX_LIST_ENTRIES * 4,
        )
        if item.virtual_path
    }

    dirs: list[dict[str, object]] = []
    files: list[dict[str, object]] = []
    for entry in raw_entries:
        name = str(entry["name"])
        relative = name[len(base):]
        if not relative:
            continue
        if entry["is_dir"]:
            dir_name = relative.rstrip("/")
            dirs.append({
                "type": "dir",
                "name": dir_name,
                "path": f"{normalized}/{dir_name}".lstrip("/"),
            })
            continue
        row = rows.get(name)
        files.append({
            "type": "file",
            "name": relative.rsplit("/", 1)[-1],
            # 路径统一用会话根相对路径（与工具参数口径一致）。
            "path": f"{normalized}/{relative}".lstrip("/"),
            "size_bytes": int(entry["size"] or 0),
            "content_type": row.content_type if row else "",
            "status": row.status if row else "",
        })
    dirs.sort(key=lambda item: str(item["name"]).lower())
    files.sort(key=lambda item: str(item["name"]).lower())
    return {
        "path": normalized or "/",
        "entries": dirs + files,
        "truncated": truncated,
    }


def create_file(
    user,
    session_id: object,
    path: str,
    data: bytes,
    *,
    content_type: str = "",
) -> dict[str, object]:
    """创建一个新文件（已存在即拒绝——覆盖是显式的 replace 决定）。

    Returns:
        dict[str, object]：产物载荷（`action=created`）+ `download_url`。

    Raises:
        ArtifactValidationError: 路径非法、同名文件/目录已存在、大小或配额越界、对象存储不可用时抛出。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path, allow_root=False)
    size_bytes = validate_size(len(data))
    normalized_type = normalize_content_type(content_type) if content_type else guess_content_type(path)
    if find_workspace_file(user, session, normalized) is not None or is_directory(session, normalized):
        raise ArtifactValidationError(
            f"{normalized} 已存在；整文件覆盖请用 replace，局部修改请用 edit",
        )

    artifact = _store_artifact(
        user,
        session,
        normalized,
        size_bytes=size_bytes,
        sha256=_sha256_of_bytes(data),
        content_type=normalized_type,
        upload=lambda object_key: bool(
            s3Utils.upload_bytes_to_s3(data, object_key, normalized_type),
        ),
    )
    payload = _artifact_with_link(artifact)
    payload["action"] = "created"
    return payload


def replace_file(
    user,
    session_id: object,
    path: str,
    data: bytes,
    *,
    content_type: str = "",
    expected_sha256: str = "",
) -> dict[str, object]:
    """用全新内容整文件覆盖一个已存在的文件。

    `expected_sha256` 提供乐观锁：与当前内容指纹不符时拒绝，避免覆盖掉
    读取之后又被更新的版本。新文件请用 `create_file`。

    Returns:
        dict[str, object]：产物载荷（`action=replaced`）+ `download_url`。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path, allow_root=False)
    size_bytes = validate_size(len(data))
    normalized_type = normalize_content_type(content_type) if content_type else guess_content_type(path)
    row = find_workspace_file(user, session, normalized)
    if row is None:
        if is_directory(session, normalized):
            raise ArtifactValidationError(f"{normalized} 是目录，不能按文件替换")
        raise ArtifactValidationError(f"文件不存在: {normalized}；新建请用 create")
    if row.status != "ready":
        raise ArtifactValidationError("文件尚未就绪，无法替换")
    expected = str(expected_sha256 or "").strip().lower()
    if expected and expected != (row.sha256 or "").lower():
        raise ArtifactValidationError("内容指纹不匹配：文件在你读取后被更新过，请先重新 read 再替换")

    artifact = _store_artifact(
        user,
        session,
        normalized,
        size_bytes=size_bytes,
        sha256=_sha256_of_bytes(data),
        content_type=normalized_type,
        upload=lambda object_key: bool(
            s3Utils.upload_bytes_to_s3(data, object_key, normalized_type),
        ),
    )
    payload = _artifact_with_link(artifact)
    payload["action"] = "replaced"
    return payload


def edit_file(
    user,
    session_id: object,
    path: str,
    edits: list[dict[str, object]],
) -> dict[str, object]:
    """对已存在文本文件做批量精确片段替换（对齐 pi/codex 的 edit 语义）。

    每条 edit 为 ``{"old_text": str, "new_text": str, "replace_all": bool}``。
    校验规则（全部通过才应用，任何一条失败整体拒绝——all-or-nothing）：
    - `old_text` 非空且必须与文件内容**逐字节一致**（上下文锚定，防止改错位置）；
    - 非 `replace_all` 时 `old_text` 必须唯一命中，多处命中会明确报数；
    - 二进制文件、超过 `MAX_EDITABLE_FILE_BYTES` 的文件拒绝。

    Returns:
        dict[str, object]：产物载荷（`action=modified`）+ `replacements`（替换处数）+ `download_url`。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path, allow_root=False)
    row = find_workspace_file(user, session, normalized)
    if row is None:
        if is_directory(session, normalized):
            raise ArtifactValidationError(f"{normalized} 是目录，不能按文本编辑")
        raise ArtifactValidationError(f"文件不存在: {normalized}；新建请用 create")
    if row.status != "ready":
        raise ArtifactValidationError("文件尚未就绪，无法编辑")
    if int(row.size_bytes or 0) > MAX_EDITABLE_FILE_BYTES:
        raise ArtifactValidationError(
            f"文件超过 {MAX_EDITABLE_FILE_BYTES // (1024 * 1024)} MB，请改用 replace 整文件替换",
        )
    if not edits:
        raise ArtifactValidationError("必须提供至少一条替换（edits）")

    raw = _download_object_to_bytes(row.object_key, MAX_EDITABLE_FILE_BYTES)
    if len(raw) > MAX_EDITABLE_FILE_BYTES:
        raise ArtifactValidationError("文件大小异常，拒绝编辑")
    if b"\x00" in raw:
        # 控制字符也能通过 UTF-8 解码，NUL 字节才是二进制的可靠信号。
        raise ArtifactValidationError("二进制文件不支持文本编辑（请用 replace 整文件替换）")
    try:
        evolving = raw.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ArtifactValidationError("二进制文件不支持文本编辑（请用 replace 整文件替换）") from error

    applied = 0
    for index, edit in enumerate(edits):
        if not isinstance(edit, dict):
            raise ArtifactValidationError(f"第 {index + 1} 条替换必须是对象")
        old_text = str(edit.get("old_text") or "")
        new_text = str(edit.get("new_text") or "")
        replace_all = bool(edit.get("replace_all") or False)
        if not old_text:
            raise ArtifactValidationError(f"第 {index + 1} 条替换的 old_text 不能为空")
        if len(old_text) > MAX_EDIT_FRAGMENT_CHARS or len(new_text) > MAX_EDIT_FRAGMENT_CHARS:
            raise ArtifactValidationError(f"第 {index + 1} 条替换片段过长（上限 {MAX_EDIT_FRAGMENT_CHARS // 1024} KB）")
        if old_text == new_text:
            raise ArtifactValidationError(f"第 {index + 1} 条替换的 old_text 与 new_text 相同，没有变化")
        count = evolving.count(old_text)
        if count == 0:
            raise ArtifactValidationError(
                f"第 {index + 1} 条替换未命中：old_text 与文件内容不一致，请先 read 核对最新内容",
            )
        if count > 1 and not replace_all:
            raise ArtifactValidationError(
                f"第 {index + 1} 条替换命中 {count} 处；请提供更长的唯一片段，或使用 replace_all",
            )
        evolving = (
            evolving.replace(old_text, new_text)
            if replace_all
            else evolving.replace(old_text, new_text, 1)
        )
        applied += count if replace_all else 1

    updated = evolving.encode("utf-8")
    if len(updated) > MAX_EDITABLE_FILE_BYTES:
        raise ArtifactValidationError("编辑后的内容超过大小上限，请改用 replace 分步处理")

    artifact = _store_artifact(
        user,
        session,
        normalized,
        size_bytes=len(updated),
        sha256=_sha256_of_bytes(updated),
        content_type=row.content_type,
        upload=lambda object_key: bool(
            s3Utils.upload_bytes_to_s3(updated, object_key, row.content_type),
        ),
    )
    payload = _artifact_with_link(artifact)
    payload["action"] = "modified"
    payload["replacements"] = applied
    return payload


def glob_files(user, session_id: object, pattern: str, *, path_prefix: str = "") -> dict[str, object]:
    """按通配模式列出会话工作区里的文件（只返回文件，不返回目录）。

    `*` 会跨目录匹配（如 `*.py` 命中所有层级的 Python 文件）；`?` 单字符。
    匹配时同时对完整路径与文件名求值，`pattern` 可带 `path` 参数指定的
    子目录前缀。

    Returns:
        dict[str, object]：含 `pattern`、`files`（路径 + 大小，按路径排序）与 `matched` 数。
    """
    import fnmatch

    raw_pattern = str(pattern or "").strip()
    if not raw_pattern:
        raise ArtifactValidationError("必须提供 pattern（通配模式，如 *.py、reports/*.md）")
    if len(raw_pattern) > 256:
        raise ArtifactValidationError("pattern 过长（上限 256 字符）")
    if raw_pattern in {"*", "*/*"}:
        raise ArtifactValidationError("pattern 过宽，请指定更具体的模式或加 path 限定范围")

    session = open_workspace_session(user, session_id)
    normalized_prefix = normalize_vfs_path(path_prefix)
    if normalized_prefix and not is_directory(session, normalized_prefix):
        _reject_missing_directory(session, normalized_prefix)
    rows = repo.list_session_files_under_prefix(
        user, int(session.pk), f"{normalized_prefix}/" if normalized_prefix else "",
        limit=MAX_SEARCH_FILES,
    )
    files: list[dict[str, object]] = []
    for row in rows:
        if not row.virtual_path:
            continue
        name = split_vfs_name(row.virtual_path)
        if (
            fnmatch.fnmatchcase(row.virtual_path, raw_pattern)
            or fnmatch.fnmatchcase(name, raw_pattern)
        ):
            files.append({
                "path": row.virtual_path,
                "size_bytes": int(row.size_bytes or 0),
                "status": row.status,
            })
    files.sort(key=lambda item: str(item["path"]))
    return {"pattern": raw_pattern, "matched": len(files), "files": files}


def search_contents(
    user,
    session_id: object,
    pattern: str,
    *,
    path_prefix: str = "",
    file_glob: str = "",
    case_sensitive: bool = False,
    max_matches: int = 100,
    context_lines: int = 0,
) -> dict[str, object]:
    """在会话工作区的文本文件里按正则搜内容（grep 语义）。

    逐行匹配（不跨行），支持上下文行；二进制文件与超过
    `MAX_SEARCH_FILE_BYTES` 的文件跳过并计数；总扫描量与返回条数有上限，
    超出时以 `truncated` 标记。

    Returns:
        dict[str, object]：含 `matches`（path/line_number/line/上下文）、`searched_files`、
        `skipped_files` 与 `truncated`。
    """
    import fnmatch

    raw_pattern = str(pattern or "").strip()
    if not raw_pattern:
        raise ArtifactValidationError("必须提供 pattern（要搜索的文本或正则）")
    if len(raw_pattern) > 256:
        raise ArtifactValidationError("pattern 过长（上限 256 字符）")
    try:
        flags = 0 if case_sensitive else re.IGNORECASE
        regex = re.compile(raw_pattern, flags)
    except re.error as error:
        raise ArtifactValidationError(f"正则不合法: {error}") from error
    if _NESTED_QUANTIFIER.search(raw_pattern):
        # 逐行匹配挡不住整行的指数回溯（如 (a+)+ 作用于十万字符行）；
        # 这类写法几乎总有等价的线性形式，直接拒绝并提示改写。
        raise ArtifactValidationError("正则包含嵌套量词（如 (a+)+），存在回溯失控风险，请改写为线性形式")
    if not 1 <= int(max_matches) <= MAX_SEARCH_MATCHES:
        raise ArtifactValidationError(f"max_matches 必须在 1..{MAX_SEARCH_MATCHES} 之间")
    if not 0 <= int(context_lines) <= MAX_SEARCH_CONTEXT_LINES:
        raise ArtifactValidationError(f"context_lines 必须在 0..{MAX_SEARCH_CONTEXT_LINES} 之间")

    session = open_workspace_session(user, session_id)
    normalized_prefix = normalize_vfs_path(path_prefix)
    if normalized_prefix and not is_directory(session, normalized_prefix):
        _reject_missing_directory(session, normalized_prefix)
    rows = repo.list_session_files_under_prefix(
        user, int(session.pk), f"{normalized_prefix}/" if normalized_prefix else "",
        limit=MAX_SEARCH_FILES,
    )

    matches: list[dict[str, object]] = []
    searched = 0
    skipped = 0
    truncated = False
    budget = MAX_SEARCH_TOTAL_BYTES
    for row in rows:
        if not row.virtual_path or len(matches) >= int(max_matches):
            truncated = truncated or len(matches) >= int(max_matches)
            break
        if row.status != "ready":
            skipped += 1
            continue
        if file_glob:
            name = split_vfs_name(row.virtual_path)
            if not (
                fnmatch.fnmatchcase(row.virtual_path, str(file_glob))
                or fnmatch.fnmatchcase(name, str(file_glob))
            ):
                skipped += 1
                continue
        if int(row.size_bytes or 0) > MAX_SEARCH_FILE_BYTES or int(row.size_bytes or 0) > budget:
            skipped += 1
            continue
        try:
            data = _download_object_to_bytes(row.object_key, MAX_SEARCH_FILE_BYTES)
        except ArtifactValidationError:
            skipped += 1
            continue
        budget -= len(data)
        # NUL 字节视为二进制文件，跳过（控制字符能通过 UTF-8 解码）。
        if b"\x00" in data:
            skipped += 1
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            skipped += 1
            continue
        searched += 1

        lines = text.splitlines()
        for line_number, line in enumerate(lines, start=1):
            if len(line) > MAX_SEARCH_LINE_CHARS:
                continue
            if not regex.search(line):
                continue
            start = max(0, line_number - 1 - int(context_lines))
            end = min(len(lines), line_number + int(context_lines))
            before = [_clip_line(lines[i]) for i in range(start, line_number - 1)]
            after = [_clip_line(lines[i]) for i in range(line_number, end)]
            matches.append({
                "path": row.virtual_path,
                "line_number": line_number,
                "line": _clip_line(line),
                "context_before": before,
                "context_after": after,
            })
            if len(matches) >= int(max_matches):
                truncated = True
                break
        if budget <= 0:
            truncated = True
            break
    return {
        "matches": matches,
        "searched_files": searched,
        "skipped_files": skipped,
        "truncated": truncated,
    }


def _clip_line(line: str) -> str:
    """把结果行裁到可展示长度。"""
    if len(line) <= MAX_SEARCH_LINE_DISPLAY:
        return line
    return line[:MAX_SEARCH_LINE_DISPLAY] + "…"


def read_file(user, session_id: object, path: str, *, max_bytes: int = 64 * 1024) -> dict[str, object]:
    """读取会话内文件的开头若干字节（文本直接返回，二进制只报元数据）。

    参数 `max_bytes` 由工具层封顶；这里只按它拉取内容，防止整文件进内存。

    Returns:
        dict[str, object]：含 `path`、`size_bytes`、`content_type`、`binary`、`truncated` 与
        `content`（文本时）。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path, allow_root=False)
    artifact = find_workspace_file(user, session, normalized)
    if artifact is None:
        if is_directory(session, normalized):
            raise ArtifactValidationError(f"{normalized} 是目录，只有文件能读取")
        raise ArtifactValidationError(f"文件不存在: {normalized}")
    if artifact.status != "ready":
        raise ArtifactValidationError("文件尚未就绪，无法读取")

    cap = max(1, min(int(max_bytes), 512 * 1024))
    try:
        client = s3Utils.get_s3_client()
        bucket = s3Utils.get_s3_bucket()
        with client.get_object(bucket, artifact.object_key) as response:
            head = response.read(cap + 1)
    except Exception as error:  # noqa: BLE001 - 存储读取失败统一转业务错误
        Log.warning(f"[Agent] 工作区读取对象失败 key={artifact.object_key}: {error}")
        raise ArtifactValidationError("对象存储不可用，读取失败") from error

    truncated = len(head) > cap
    head = head[:cap]
    binary = b"\x00" in head
    content = ""
    if not binary:
        try:
            content = head.decode("utf-8")
        except UnicodeDecodeError:
            if truncated:
                # 截断点可能落在多字节字符中间，宽松解码并保留截断标记。
                content = head.decode("utf-8", errors="replace")
            else:
                binary = True
                content = ""
    return {
        "path": normalized,
        "size_bytes": int(artifact.size_bytes or 0),
        "content_type": artifact.content_type,
        # 乐观锁锚点：replace 时带上它，防止覆盖掉读取之后又被更新的版本。
        "sha256": artifact.sha256,
        "binary": binary,
        "truncated": truncated,
        "content": content,
    }


def delete_entry(user, session_id: object, path: str, *, recursive: bool = False) -> dict[str, object]:
    """删除一个文件或目录。

    文件直接走产物删除链路；目录在非递归时必须为空（只有占位对象），
    递归时先删全部后代文件，再清掉前缀下的占位对象。

    Returns:
        dict[str, object]：含删除类型、成功清单与清理未完成标记。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path, allow_root=False)
    prefix = session_workspace_prefix(int(user.pk), int(session.pk))

    file_row = find_workspace_file(user, session, normalized)
    if file_row is not None:
        _record, cleanup_ok = delete_upload(
            user, file_row.artifact_uuid, expected_version=int(file_row.version or 1),
        )
        return {
            "type": "file",
            "path": normalized,
            "deleted_files": 1,
            "cleanup_pending": not cleanup_ok,
        }

    if not is_directory(session, normalized):
        raise ArtifactValidationError(f"路径不存在: {normalized}")

    dir_prefix = f"{prefix}{normalized}/"
    rows: list[AgentArtifact] = []
    row_failures = 0
    if not recursive:
        children = [
            entry for entry in _storage_entries(dir_prefix, recursive=True, max_objects=2)
            if entry["name"] != dir_prefix
        ]
        if children:
            raise ArtifactValidationError(
                f"目录 {normalized} 非空；确认要连带删除时使用 recursive=true",
            )
    else:
        rows = repo.list_session_files_under_prefix(user, int(session.pk), f"{normalized}/")
        for row in rows:
            try:
                delete_upload(user, row.artifact_uuid, expected_version=int(row.version or 1))
            except (repo.NotFound, repo.VersionConflict, ArtifactValidationError) as error:
                row_failures += 1
                Log.warning(f"[Agent] 递归删除产物失败 uuid={row.artifact_uuid}: {error}")

    # 有删除失败的行仍是 active 状态：不能把它的对象也扫掉，否则形成
    # "状态 ready、对象已删"的失真（比留孤儿更难恢复）。
    cleanup_ok = bool(row_failures == 0) and bool(
        s3Utils.delete_s3_objects_by_prefix(dir_prefix),
    )
    return {
        "type": "dir",
        "path": normalized,
        "deleted_files": len(rows) - row_failures if recursive else 0,
        "cleanup_pending": not cleanup_ok,
    }


def move_entry(user, session_id: object, source: str, target: str) -> dict[str, object]:
    """移动或重命名一个文件/目录（S3 服务端复制，数据不过 Django）。

    目录移动会级联改写全部后代文件的对象键与路径；任何一步失败都会
    把已产生的复制补偿删掉，不留半移动状态。

    Returns:
        dict[str, object]：含 `type`、`source`、`target` 与（目录时的）`moved_files`。
    """
    session = open_workspace_session(user, session_id)
    source_path = normalize_vfs_path(source, allow_root=False)
    target_path = normalize_vfs_path(target, allow_root=False)
    if source_path == target_path:
        raise ArtifactValidationError("源路径与目标路径相同")
    ensure_object_key_fits(int(user.pk), int(session.pk), target_path)
    if find_workspace_file(user, session, target_path) is not None or is_directory(session, target_path):
        raise ArtifactValidationError(f"目标路径已存在: {target_path}")

    prefix = session_workspace_prefix(int(user.pk), int(session.pk))
    file_row = find_workspace_file(user, session, source_path)

    if file_row is not None:
        if file_row.status != "ready":
            raise ArtifactValidationError("文件尚未就绪，无法移动")
        target_key = session_object_key(int(user.pk), int(session.pk), target_path)
        if not s3Utils.copy_s3_object(file_row.object_key, target_key):
            raise ArtifactValidationError("对象存储不可用，移动失败")
        try:
            repo.update_artifact_location(
                file_row.pk,
                expected_version=int(file_row.version or 1),
                object_key=target_key,
                virtual_path=target_path,
                file_name=sanitize_file_name(split_vfs_name(target_path)),
            )
        except repo.VersionConflict as error:
            # 行更新失败：把已复制的新对象清掉，保持"没移动过"的状态。
            s3Utils.delete_file_from_s3(target_key)
            raise ArtifactValidationError("文件在移动期间被并发更新，请重试") from error
        except IntegrityError as error:
            # 目标路径残留的 stale 行（failed/expired/deleted）占着 object_key。
            # 对象已复制到目标键：先清 stale 行重试行更新；只有彻底失败才
            # 补偿删掉目标对象。
            if not _retire_stale_rows(user, session, target_path):
                s3Utils.delete_file_from_s3(target_key)
                raise ArtifactValidationError("目标路径被并发占用，请重试") from error
            try:
                repo.update_artifact_location(
                    file_row.pk,
                    expected_version=int(file_row.version or 1),
                    object_key=target_key,
                    virtual_path=target_path,
                    file_name=sanitize_file_name(split_vfs_name(target_path)),
                )
            except (repo.VersionConflict, IntegrityError) as retry_error:
                s3Utils.delete_file_from_s3(target_key)
                raise ArtifactValidationError("文件在移动期间被并发更新，请重试") from retry_error
        delete_object(file_row.object_key)
        return {"type": "file", "source": source_path, "target": target_path, "moved_files": 1}

    if not is_directory(session, source_path):
        raise ArtifactValidationError(f"源路径不存在: {source_path}")
    if target_path.startswith(f"{source_path}/"):
        raise ArtifactValidationError("不能把目录移动到它自身内部")

    source_prefix = f"{prefix}{source_path}/"
    target_prefix = f"{prefix}{target_path}/"
    limit = MAX_PACK_MEMBERS * 4
    objects = _storage_entries(source_prefix, recursive=True, max_objects=limit + 1)
    rows = repo.list_session_files_under_prefix(
        user, int(session.pk), f"{source_path}/", limit=limit + 1,
    )
    if len(objects) > limit or len(rows) > limit:
        raise ArtifactValidationError("目录内容过多，无法整体移动")

    for entry in objects:
        name = str(entry["name"])
        target_key = f"{target_prefix}{name[len(source_prefix):]}"
        if not s3Utils.copy_s3_object(name, target_key):
            s3Utils.delete_s3_objects_by_prefix(target_prefix)
            raise ArtifactValidationError("对象存储不可用，目录移动失败")

    def _update_rows() -> None:
        """在事务内把源前缀下全部行的虚拟路径与对象键级联改写（带乐观锁）。"""
        with transaction.atomic():
            current = repo.list_session_files_under_prefix(
                user, int(session.pk), f"{source_path}/", limit=limit + 1,
            )
            if [(row.pk, row.version) for row in current] != [(row.pk, row.version) for row in rows]:
                raise repo.VersionConflict("目录成员在移动期间发生变化")
            for row in rows:
                relative = row.virtual_path[len(source_path) + 1:]
                repo.update_artifact_location(
                    row.pk,
                    expected_version=int(row.version or 1),
                    object_key=f"{target_prefix}{relative}",
                    virtual_path=f"{target_path}/{relative}",
                    file_name=sanitize_file_name(split_vfs_name(relative)),
                )

    try:
        _update_rows()
    except repo.VersionConflict as error:
        # 源行被并发更新：整段清掉已复制对象，保持"没移动过"。
        s3Utils.delete_s3_objects_by_prefix(target_prefix)
        raise ArtifactValidationError("目录在移动期间被并发更新，请重试") from error
    except IntegrityError as error:
        # 目标路径残留 stale 行占 object_key：清行重试；重试仍失败才清已复制对象。
        if not _retire_stale_rows(user, session, target_path):
            s3Utils.delete_s3_objects_by_prefix(target_prefix)
            raise ArtifactValidationError("目录在移动期间被并发更新，请重试") from error
        try:
            _update_rows()
        except (repo.VersionConflict, IntegrityError) as retry_error:
            s3Utils.delete_s3_objects_by_prefix(target_prefix)
            raise ArtifactValidationError("目录在移动期间被并发更新，请重试") from retry_error

    for entry in objects:
        s3Utils.delete_file_from_s3(str(entry["name"]))
    return {
        "type": "dir",
        "source": source_path,
        "target": target_path,
        "moved_files": len(rows),
    }


def pack_entries(
    user,
    session_id: object,
    sources: list[str],
    archive_path: str,
    *,
    archive_format: str = "zip",
) -> dict[str, object]:
    """把若干文件/目录打包成压缩包并写回工作区。

    来源可以是文件路径或目录路径（目录递归收全部后代文件）。容器按
    `archive_path` 落在会话工作区里，同名覆盖；打包容器本身也是产物，
    受 TTL 与配额约束。

    Returns:
        dict[str, object]：产物载荷 + `members`（成员数）与 `download_url`。
    """
    if str(archive_format) not in ARCHIVE_FORMATS:
        raise ArtifactValidationError(
            f"不支持的打包格式 {archive_format!r}；可选：{'、'.join(ARCHIVE_FORMATS)}",
        )
    if not sources:
        raise ArtifactValidationError("至少提供一个打包来源")

    if len(sources) > MAX_PACK_SOURCES:
        raise ArtifactValidationError(f"打包来源过多（上限 {MAX_PACK_SOURCES} 个）")
    session = open_workspace_session(user, session_id)
    normalized_sources: list[str] = []
    for raw in sources:
        normalized = normalize_vfs_path(raw, allow_root=False)
        if normalized not in normalized_sources:
            normalized_sources.append(normalized)

    prefix = session_workspace_prefix(int(user.pk), int(session.pk))
    members: dict[str, dict[str, object]] = {}
    total_bytes = 0
    for source in normalized_sources:
        row = find_workspace_file(user, session, source)
        if row is not None:
            if row.status != "ready":
                raise ArtifactValidationError(f"文件尚未就绪，无法打包: {source}")
            if row.virtual_path not in members:
                members[row.virtual_path] = {
                    "object_key": row.object_key,
                    "size": int(row.size_bytes or 0),
                }
                total_bytes += int(row.size_bytes or 0)
            if len(members) > MAX_PACK_MEMBERS:
                raise ArtifactValidationError(f"打包成员过多（上限 {MAX_PACK_MEMBERS} 个）")
            continue
        if not is_directory(session, source):
            raise ArtifactValidationError(f"打包来源不存在: {source}")
        source_prefix = f"{prefix}{source}/"
        limit = MAX_PACK_MEMBERS * 4
        entries = _storage_entries(source_prefix, recursive=True, max_objects=limit + 1)
        if len(entries) > limit:
            raise ArtifactValidationError("目录内容过多，无法完整打包")
        for entry in entries:
            name = str(entry["name"])
            relative = name[len(prefix):]
            if entry["is_dir"] or not relative:
                continue  # 目录占位对象不进容器
            if relative in members:
                continue
            members[relative] = {"object_key": name, "size": int(entry["size"] or 0)}
            total_bytes += int(entry["size"] or 0)
            if len(members) > MAX_PACK_MEMBERS:
                raise ArtifactValidationError(f"打包成员过多（上限 {MAX_PACK_MEMBERS} 个）")
    if not members:
        raise ArtifactValidationError("打包来源里没有可用文件")
    if total_bytes > MAX_PACK_INPUT_BYTES:
        raise ArtifactValidationError(f"打包总大小超过上限（{MAX_PACK_INPUT_BYTES // (1024 * 1024)} MB）")

    archive_name = normalize_vfs_path(archive_path, allow_root=False)
    normalized_type = ARCHIVE_CONTENT_TYPES[str(archive_format)]
    if is_directory(session, archive_name):
        raise ArtifactValidationError(f"同名目录已存在，无法写入压缩包: {archive_name}")

    tmp_dir = tempfile.mkdtemp(prefix="agent-ws-pack-")
    try:
        local_members: list[tuple[str, str]] = []
        for index, (relative, meta) in enumerate(members.items()):
            dest = os.path.join(tmp_dir, f"{index:04d}_{relative.rsplit('/', 1)[-1]}")
            _download_object_to_file(str(meta["object_key"]), dest)
            local_members.append((relative, dest))

        archive_file = os.path.join(tmp_dir, "bundle")
        if str(archive_format) == "zip":
            with zipfile.ZipFile(archive_file, "w", zipfile.ZIP_DEFLATED) as bundle:
                for relative, local in local_members:
                    bundle.write(local, arcname=relative)
        else:
            with tarfile.open(archive_file, "w:gz") as bundle:
                for relative, local in local_members:
                    bundle.add(local, arcname=relative)

        size_bytes = validate_size(os.path.getsize(archive_file))
        artifact = _store_artifact(
            user,
            session,
            archive_name,
            size_bytes=size_bytes,
            sha256=_sha256_of_file(archive_file),
            content_type=normalized_type,
            upload=lambda object_key: bool(
                s3Utils.upload_file_to_s3(archive_file, object_key, normalized_type),
            ),
        )
        payload = _artifact_with_link(artifact)
        payload["action"] = "packed"
        payload["members"] = len(local_members)
        return payload
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def share_file(user, session_id: object, path: str) -> dict[str, object]:
    """为会话内文件签发一条临时下载链接（给用户直接取件）。

    Returns:
        dict[str, object]：含 `path`、`url`、`expires_seconds` 与产物载荷。
    """
    session = open_workspace_session(user, session_id)
    normalized = normalize_vfs_path(path, allow_root=False)
    row = find_workspace_file(user, session, normalized)
    if row is None:
        if is_directory(session, normalized):
            raise ArtifactValidationError("目录不能直接分享，请先打包成压缩包")
        raise ArtifactValidationError(f"文件不存在: {normalized}")
    if row.status != "ready":
        raise ArtifactValidationError("文件尚未就绪，无法分享")

    from src.apps.agent.services import artifacts as artifact_service

    artifact, url = artifact_service.issue_download_ticket(user, row.artifact_uuid)
    payload = artifact_payload(artifact)
    payload.update({
        "path": normalized,
        "url": str(url or ""),
        "expires_seconds": DOWNLOAD_URL_EXPIRES_SECONDS,
    })
    return payload


def clear_session_storage(user_id: int, session_id: int) -> bool:
    """清空某会话工作区在对象存储里的整个前缀（含目录占位对象）。

    供产物清理链路在删除会话全部产物行之后调用，把不占数据库行的
    目录占位对象一并扫掉。
    """
    return bool(
        s3Utils.delete_s3_objects_by_prefix(
            session_workspace_prefix(int(user_id), int(session_id)),
        )
    )


def purge_session_if_empty(user_id: int, session_id: int) -> bool:
    """当会话已无任何有效产物时，清扫其工作区前缀（TTL 收口用）。

    Returns:
        bool：是否执行了清扫。
    """
    remaining = AgentArtifact.objects.filter(
        user_id=int(user_id),
        session_id=int(session_id),
        status__in=ACTIVE_STATUSES,
    ).exists()
    if remaining:
        return False
    return clear_session_storage(int(user_id), int(session_id))


__all__ = [
    "ARCHIVE_CONTENT_TYPES",
    "ARCHIVE_FORMATS",
    "MAX_EDITABLE_FILE_BYTES",
    "MAX_EDIT_FRAGMENT_CHARS",
    "MAX_LIST_ENTRIES",
    "MAX_PACK_INPUT_BYTES",
    "MAX_PACK_MEMBERS",
    "MAX_PACK_SOURCES",
    "MAX_SEARCH_CONTEXT_LINES",
    "MAX_SEARCH_FILES",
    "MAX_SEARCH_FILE_BYTES",
    "MAX_SEARCH_LINE_CHARS",
    "MAX_SEARCH_LINE_DISPLAY",
    "MAX_SEARCH_MATCHES",
    "MAX_SEARCH_TOTAL_BYTES",
    "MAX_VFS_NAME_LENGTH",
    "MAX_VFS_PATH_DEPTH",
    "MAX_VFS_PATH_LENGTH",
    "clear_session_storage",
    "create_file",
    "delete_entry",
    "edit_file",
    "find_workspace_file",
    "glob_files",
    "guess_content_type",
    "is_directory",
    "list_directory",
    "make_directory",
    "move_entry",
    "normalize_vfs_path",
    "open_workspace_session",
    "pack_entries",
    "purge_session_if_empty",
    "read_file",
    "replace_file",
    "search_contents",
    "session_object_key",
    "share_file",
    "split_vfs_name",
]


def input_bytes(user, session_id, path):
    session = open_workspace_session(user, session_id)
    return _read_input(user, session, path, MAX_EDITABLE_FILE_BYTES)


def _read_input(user, session, path, remaining):
    row = find_workspace_file(user, session, path)
    if row is None:
        raise ArtifactValidationError("找不到指定的工作区输入文件")
    if row.size_bytes > remaining:
        raise ArtifactValidationError("输入文件总大小超过工作区编辑容量")
    content = _download_object_to_bytes(row.object_key, remaining)
    if len(content) != row.size_bytes or len(content) > remaining:
        raise ArtifactValidationError("输入文件大小已改变，请重新读取")
    return content


def sandbox_inputs(user, session_id, paths):
    import base64

    session = open_workspace_session(user, session_id)
    remaining = MAX_EDITABLE_FILE_BYTES
    files = {}
    for path in paths:
        content = _read_input(user, session, path, remaining)
        files[path] = base64.b64encode(content).decode("ascii")
        remaining -= len(content)
    return files
