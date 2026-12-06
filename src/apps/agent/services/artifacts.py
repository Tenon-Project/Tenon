"""会话产物（临时工作区）服务。

对象存储用宿主 `util.s3Utils`（S3 兼容存储）。

为什么把外部调用与状态变更分开：写入对象存储是外部副作用，如果和
数据库状态变更放在同一个事务里，事务回滚后会留下无人引用的对象（或者
对象删了但数据库还认为文件可用）。这里的每个方法都遵守：
**先提交状态，再处理对象；对象失败只记录，不影响已提交的状态**。
"""
from __future__ import annotations

import re

from src.apps.agent import repositories as repo
from src.apps.agent.repositories.artifacts import (
    ACTIVE_STATUSES,
    DELETABLE_STATUSES,
    MAX_ARTIFACT_BYTES,
    MAX_USER_ARTIFACTS,
    MAX_USER_ARTIFACT_BYTES,
)
from src.util.logger import Log


#: 预签名 URL 的有效期（秒）。
UPLOAD_URL_EXPIRES_SECONDS = 15 * 60
DOWNLOAD_URL_EXPIRES_SECONDS = 15 * 60

#: 允许的内容类型；不在清单里的统一按二进制流处理，避免 Content-Type 被
#: 用来让浏览器把上传内容当 HTML 执行。
ALLOWED_CONTENT_TYPES = frozenset({
    "application/gzip",
    "application/json",
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "image/gif",
    "image/jpeg",
    "image/png",
    "image/webp",
    "text/csv",
    "text/markdown",
    "text/plain",
})


class ArtifactValidationError(ValueError):
    """产物参数或状态不合法；消息可直接展示给用户。"""


def sanitize_file_name(value: str) -> str:
    """净化文件名。

    只保留最后一段，剔除控制字符与路径分隔符：文件名会拼进对象键，
    未净化的值可以包含 `../` 从而写到别人的命名空间。

    Parameters
    ----------
    value:
        原始文件名。

    Returns
    -------
    str
        安全的文件名。

    Raises
    ------
    ArtifactValidationError
        净化后为空时抛出。
    """
    raw = str(value or "").replace("\\", "/").split("/")[-1].strip()
    raw = raw.replace("\x00", "")
    if not raw or raw in {".", ".."}:
        raise ArtifactValidationError("文件名不能为空")
    return re.sub(r"[\r\n\t/\\]+", "_", raw)[:255]


def normalize_content_type(value: str) -> str:
    """归一内容类型；未知类型降级为二进制流。"""
    content_type = str(value or "application/octet-stream").split(";", 1)[0].strip().lower()
    if not content_type:
        return "application/octet-stream"
    if content_type not in ALLOWED_CONTENT_TYPES:
        return "application/octet-stream"
    return content_type


def validate_size(value: int) -> int:
    """校验单文件大小。

    Raises
    ------
    ArtifactValidationError
        非正整数或超过上限时抛出。
    """
    if isinstance(value, bool):
        raise ArtifactValidationError("文件大小必须是整数")
    try:
        size = int(value)
    except (TypeError, ValueError) as error:
        raise ArtifactValidationError("文件大小必须是整数") from error
    if size < 1:
        raise ArtifactValidationError("文件不能为空")
    if size > MAX_ARTIFACT_BYTES:
        raise ArtifactValidationError("单个文件不能超过 512 MB")
    return size


def enforce_quota(user, incoming_size: int) -> None:
    """校验当前用户的产物配额。

    Parameters
    ----------
    user:
        当前用户。
    incoming_size:
        本次要新增的字节数。

    Raises
    ------
    ArtifactValidationError
        文件数或总容量超限时抛出。
    """
    if repo.count_artifacts(user) >= MAX_USER_ARTIFACTS:
        raise ArtifactValidationError(f"临时工作区最多保留 {MAX_USER_ARTIFACTS} 个文件")
    used = repo.total_active_bytes(user)
    if used + int(incoming_size) > MAX_USER_ARTIFACT_BYTES:
        raise ArtifactValidationError("临时工作区容量不足，单用户上限为 2 GB")


def initiate_upload(
    user,
    *,
    file_name: str,
    content_type: str,
    size_bytes: int,
    session_id: str = "",
    idempotency_key: str = "",
):
    """创建待上传记录并签发上传授权。

    Parameters
    ----------
    user:
        当前用户。
    file_name:
        原始文件名，内部会净化。
    content_type:
        原始内容类型，内部会归一。
    size_bytes:
        声明的字节数。
    session_id:
        关联会话；非空时必须属于当前用户且未删除。
    idempotency_key:
        幂等键。

    Returns
    -------
    tuple[AgentArtifact, dict[str, object]]
        产物记录与上传授权（`url` / `headers` / `expires_at`）。

    Raises
    ------
    ArtifactValidationError
        参数不合法、配额不足或对象存储不可用。
    """
    from src.apps.agent.repositories.artifacts import artifact_object_key
    from src.util import s3Utils

    normalized_name = sanitize_file_name(file_name)
    normalized_type = normalize_content_type(content_type)
    normalized_size = validate_size(size_bytes)

    resolved_session_id = None
    raw_session = str(session_id or "").strip()
    if raw_session:
        try:
            session = repo.get_session(user, raw_session)
        except repo.NotFound as error:
            raise ArtifactValidationError("会话不存在或不可用") from error
        if session.state != "open":
            raise ArtifactValidationError("会话不存在或不可用")
        resolved_session_id = session.pk

    enforce_quota(user, normalized_size)

    artifact = repo.create_artifact(
        user,
        file_name=normalized_name,
        content_type=normalized_type,
        size_bytes=normalized_size,
        session_id=resolved_session_id,
        idempotency_key=str(idempotency_key or "").strip() or None,
    )

    # 对象键按用户分桶；重复调用同一幂等键时复用既有记录的对象键。
    object_key = artifact.object_key or artifact_object_key(
        int(user.pk), artifact.artifact_uuid, artifact.file_name,
    )
    url = s3Utils.get_presigned_put_url(object_key, expires=UPLOAD_URL_EXPIRES_SECONDS)
    if not url:
        # 授权签发失败：把记录置为 failed，避免留下永远 pending 的僵尸行。
        repo.transition_artifact(
            artifact.pk, expected_version=int(artifact.version or 1), status="failed",
        )
        raise ArtifactValidationError("对象存储不可用，无法签发上传授权")

    return artifact, {
        "url": url,
        "headers": {"Content-Type": artifact.content_type},
        "expires_at": artifact.expires_at.isoformat() if artifact.expires_at else "",
    }


def complete_upload(user, artifact_uuid: str, *, expected_version: int):
    """校验对象存储里的实际内容后把产物标记为可用。

    校验三项：对象存在、字节数与声明一致、SHA-256 可计算。三项都通过才
    置 `ready`——只信客户端声明的 size 等于让客户端自己决定校验结果。

    Parameters
    ----------
    user:
        当前用户。
    artifact_uuid:
        产物 UUID。
    expected_version:
        客户端持有的版本。

    Returns
    -------
    AgentArtifact
        更新后的产物。

    Raises
    ------
    ArtifactValidationError
        校验失败或状态不允许完成。
    """
    from src.util import s3Utils

    artifact = repo.get_artifact(user, artifact_uuid)
    if artifact.status == "ready":
        return artifact
    if artifact.status != "pending":
        raise ArtifactValidationError("临时文件当前状态不可完成上传")
    if int(artifact.version or 1) != int(expected_version):
        raise repo.VersionConflict("制品版本冲突")

    info = s3Utils.get_s3_object_info(artifact.object_key)
    if info is None:
        raise ArtifactValidationError("文件尚未上传到对象存储")
    actual_size = int(getattr(info, "size", 0) or 0)
    if actual_size != int(artifact.size_bytes):
        failed = repo.transition_artifact(
            artifact.pk, expected_version=expected_version, status="failed",
        )
        delete_object(failed.object_key)
        raise ArtifactValidationError("上传文件大小校验失败")

    checksum = s3Utils.calculate_s3_object_sha256(artifact.object_key)
    if not checksum or not re.fullmatch(r"[0-9a-f]{64}", str(checksum)):
        raise ArtifactValidationError("上传文件 SHA-256 计算失败")

    return repo.transition_artifact(
        artifact.pk, expected_version=expected_version, status="ready", sha256=str(checksum),
    )


def issue_download_ticket(user, artifact_uuid: str) -> tuple[object, str]:
    """签发下载授权。

    Returns
    -------
    tuple[AgentArtifact, str]
        产物与预签名下载 URL；未就绪时 URL 为空串。

    Raises
    ------
    ArtifactValidationError
        产物已失效或不在可读状态。
    """
    from src.util import s3Utils

    artifact = repo.get_artifact(user, artifact_uuid)
    if artifact.status not in ACTIVE_STATUSES:
        raise ArtifactValidationError("临时文件已失效")
    if artifact.status != "ready":
        return artifact, ""
    url = s3Utils.get_presigned_url(artifact.object_key, expires=DOWNLOAD_URL_EXPIRES_SECONDS)
    return artifact, str(url or "")


def delete_upload(user, artifact_uuid: str, *, expected_version: int) -> tuple[object, bool]:
    """删除产物：先改数据库状态，再删对象。

    Returns
    -------
    tuple[AgentArtifact, bool]
        产物与"对象是否已清理干净"。

    Raises
    ------
    ArtifactValidationError
        状态不允许删除。
    """
    artifact = repo.get_artifact(user, artifact_uuid)
    if artifact.status in {"deleted", "expired"}:
        return artifact, delete_object(artifact.object_key)
    if artifact.status not in DELETABLE_STATUSES:
        raise ArtifactValidationError("临时文件当前状态不可删除")
    if int(artifact.version or 1) != int(expected_version):
        raise repo.VersionConflict("制品版本冲突")

    deleted = repo.transition_artifact(
        artifact.pk, expected_version=expected_version, status="deleted",
    )
    return deleted, delete_object(deleted.object_key)


def clear_session_workspace(user, session_id: str) -> dict[str, list[str]]:
    """清空某个会话的产物。

    逐个删除并记录失败项：一个文件的对象删除失败不应该让整批回滚，
    前端需要知道"哪些还没清掉"。全部产物行删除后，把会话工作区前缀
    （目录占位对象等不占数据库行的对象）一并扫掉。

    Returns
    -------
    dict[str, list[str]]
        ``{"deleted": [...], "failed": [...]}``。
    """
    deleted: list[str] = []
    failed: list[str] = []
    for artifact in repo.list_artifacts(user, session_id=session_id):
        try:
            _record, cleanup_ok = delete_upload(
                user, artifact.artifact_uuid, expected_version=int(artifact.version or 1),
            )
        except (ArtifactValidationError, repo.VersionConflict, repo.NotFound):
            failed.append(artifact.artifact_uuid)
            continue
        (deleted if cleanup_ok else failed).append(artifact.artifact_uuid)
    if not failed:
        from src.apps.agent.services.workspace import clear_session_storage

        try:
            clear_session_storage(int(user.pk), int(session_id))
        except (TypeError, ValueError) as error:
            Log.warning(f"[Agent] 清扫会话工作区前缀失败 session={session_id}: {error}")
    return {"deleted": deleted, "failed": failed}


def delete_object(object_key: str) -> bool:
    """删除对象存储里的对象；失败只记录日志。

    Parameters
    ----------
    object_key:
        对象键。

    Returns
    -------
    bool
        是否删除成功。
    """
    from src.util import s3Utils

    if not object_key:
        return True
    try:
        return bool(s3Utils.delete_file_from_s3(object_key))
    except Exception as error:  # noqa: BLE001 - 对象清理失败不能影响已提交的状态
        Log.warning(f"[Agent] 清理产物对象失败 key={object_key}: {error}")
        return False


def artifact_payload(artifact) -> dict[str, object]:
    """把产物实例投影成响应体。"""
    return {
        "artifact_id": artifact.artifact_uuid,
        "file_name": artifact.file_name,
        # 会话工作区文件带虚拟路径；用户直传的扁平文件为空串。
        "path": artifact.virtual_path or "",
        "content_type": artifact.content_type,
        "size_bytes": int(artifact.size_bytes or 0),
        "sha256": artifact.sha256,
        "status": artifact.status,
        "expires_at": artifact.expires_at.isoformat() if artifact.expires_at else "",
        "version": int(artifact.version or 1),
        "session_id": str(artifact.session_id) if artifact.session_id else "",
        "created_at": artifact.created_at.isoformat() if artifact.created_at else "",
    }


__all__ = [
    "ALLOWED_CONTENT_TYPES",
    "ArtifactValidationError",
    "DOWNLOAD_URL_EXPIRES_SECONDS",
    "UPLOAD_URL_EXPIRES_SECONDS",
    "artifact_payload",
    "clear_session_workspace",
    "complete_upload",
    "delete_object",
    "delete_upload",
    "enforce_quota",
    "initiate_upload",
    "issue_download_ticket",
    "normalize_content_type",
    "sanitize_file_name",
    "validate_size",
]