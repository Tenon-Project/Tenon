"""会话产物（临时工作区）的数据访问。

与插件的差异：**不再依赖 SDK 的对象存储端口**，直接使用宿主
`util.s3Utils`（S3 兼容实现，接口一致）。对象键按
`user_id` 分桶，避免跨用户覆盖。
"""
from __future__ import annotations

import uuid as _uuid
from datetime import datetime, timedelta, timezone as _timezone

from django.db import transaction
from django.db.models import F, Sum

from src.apps.agent.models import AgentArtifact
from src.apps.agent.repositories.conversation import NotFound, VersionConflict


#: 产物生命周期（小时）；到期后由清理任务删除对象与行。
ARTIFACT_TTL_HOURS = 24
#: 单文件大小上限 512 MB。
MAX_ARTIFACT_BYTES = 512 * 1024 * 1024
#: 单用户总容量上限 2 GB。
MAX_USER_ARTIFACT_BYTES = 2 * 1024 * 1024 * 1024
#: 单用户最多保留的文件数。
MAX_USER_ARTIFACTS = 100

#: 对象键的顶层命名空间。
WORKSPACE_ROOT = "agent-workspace"
#: 会话工作区文件的键段（会话内虚拟路径挂在它下面）。
SESSION_SEGMENT = "sessions"

#: 仍可读取的状态。
ACTIVE_STATUSES = ("pending", "ready")
#: 可删除的状态。
DELETABLE_STATUSES = ("pending", "ready", "failed")


def artifact_object_key(user_id: int, artifact_uuid: str, file_name: str) -> str:
    """产物在对象存储里的键。

    按用户分桶：同名文件在不同用户之间互不覆盖，也便于按用户清理配额。
    """
    return f"{WORKSPACE_ROOT}/{int(user_id)}/{artifact_uuid}/{file_name}"


def session_workspace_prefix(user_id: int, session_id: int) -> str:
    """会话工作区的对象键前缀。

    会话工作区是一棵 S3 前缀树：目录即键前缀，文件键是
    ``<根>/<user_id>/<sessions 段>/<session_id>/<会话内路径>``。前缀里的
    user_id 与 session_id 都来自服务端可信数据，用户输入只允许出现在
    经过净化的会话内路径段。
    """
    return f"{WORKSPACE_ROOT}/{int(user_id)}/{SESSION_SEGMENT}/{int(session_id)}/"


def list_artifacts(
    user,
    *,
    session_id=None,
    limit: int = 100,
) -> list[AgentArtifact]:
    """列出当前用户的产物。

    Parameters
    ----------
    user:
        当前用户；归属过滤必须显式写（ORM 不会自动加）。
    session_id:
        限定会话；None 表示不限。
    limit:
        条数上限。

    Returns
    -------
    list[AgentArtifact]
        按创建时间倒序。
    """
    query = AgentArtifact.objects.filter(user=user, status__in=ACTIVE_STATUSES)
    if session_id is not None:
        query = query.filter(session_id=session_id)
    return list(query.order_by("-created_at", "-id")[:max(1, min(limit, 200))])


def count_artifacts(user) -> int:
    """当前用户的有效产物数量，用于配额判断。"""
    return AgentArtifact.objects.filter(user=user, status__in=ACTIVE_STATUSES).count()


def total_active_bytes(user) -> int:
    """当前用户有效产物的总字节数。"""
    value = AgentArtifact.objects.filter(
        user=user, status__in=ACTIVE_STATUSES,
    ).aggregate(total=Sum("size_bytes"))["total"]
    return int(value or 0)


def get_artifact(user, artifact_uuid: str) -> AgentArtifact:
    """按 UUID 取产物并校验归属。

    Raises
    ------
    NotFound
        产物不存在或不属于该用户。
    """
    artifact = AgentArtifact.objects.filter(
        artifact_uuid=str(artifact_uuid), user=user,
    ).first()
    if artifact is None:
        raise NotFound(f"临时文件不存在: {artifact_uuid}")
    return artifact


def create_artifact(
    user,
    *,
    file_name: str,
    content_type: str,
    size_bytes: int,
    session_id=None,
    idempotency_key: str | None = None,
    object_key: str | None = None,
    virtual_path: str | None = None,
) -> AgentArtifact:
    """创建待上传产物记录。

    记录先落库（`status=pending`），预签名 URL 由调用方在**事务之外**申请：
    对象存储是外部副作用，放进事务会在事务回滚后留下无用授权。

    Parameters
    ----------
    user:
        归属用户。
    file_name:
        已净化的文件名。
    content_type:
        已归一的内容类型。
    size_bytes:
        声明的字节数。
    session_id:
        关联会话；None 表示不关联。
    idempotency_key:
        幂等键；重复提交返回已有行。
    object_key:
        显式指定对象键（会话工作区文件按路径编码）；缺省按产物 UUID 分桶。
    virtual_path:
        会话内虚拟路径（Agent 工作区文件必填）；缺省空串表示扁平上传。

    Returns
    -------
    AgentArtifact
        新建或已存在的产物。
    """
    if idempotency_key:
        existing = AgentArtifact.objects.filter(idempotency_key=idempotency_key).first()
        if existing is not None:
            return existing

    artifact_uuid = str(_uuid.uuid4())
    return AgentArtifact.objects.create(
        artifact_uuid=artifact_uuid,
        user=user,
        session_id=session_id,
        file_name=str(file_name)[:255],
        virtual_path=str(virtual_path or "")[:255],
        object_key=str(object_key)
        if object_key
        else artifact_object_key(int(user.pk), artifact_uuid, str(file_name)),
        content_type=str(content_type)[:120],
        size_bytes=int(size_bytes),
        status="pending",
        expires_at=datetime.now(_timezone.utc) + timedelta(hours=ARTIFACT_TTL_HOURS),
        idempotency_key=idempotency_key,
    )


def transition_artifact(
    artifact_id,
    *,
    expected_version: int,
    status: str,
    sha256: str | None = None,
) -> AgentArtifact:
    """按版本推进产物状态。

    Parameters
    ----------
    artifact_id:
        产物主键。
    expected_version:
        客户端持有的版本。
    status:
        目标状态（pending / ready / failed / deleted / expired）。
    sha256:
        完成上传时写入的内容指纹。

    Returns
    -------
    AgentArtifact
        更新后的产物。

    Raises
    ------
    NotFound
        产物不存在。
    VersionConflict
        版本不匹配。
    """
    with transaction.atomic():
        artifact = AgentArtifact.objects.select_for_update().filter(pk=artifact_id).first()
        if artifact is None:
            raise NotFound(f"临时文件不存在: {artifact_id}")
        if int(artifact.version or 1) != int(expected_version):
            raise VersionConflict("制品版本冲突")
        artifact.status = str(status)
        if sha256 is not None:
            artifact.sha256 = str(sha256)
        artifact.version = F("version") + 1
        artifact.save()
        artifact.refresh_from_db()
    return artifact


def delete_artifact_row(artifact_id, *, expected_version: int) -> AgentArtifact:
    """按版本把产物置为已删除（先改状态，对象删除在事务外）。"""
    return transition_artifact(
        artifact_id, expected_version=expected_version, status="deleted",
    )


def find_session_file(user, session_id, virtual_path: str) -> AgentArtifact | None:
    """按会话内虚拟路径取有效产物。

    Parameters
    ----------
    user:
        归属用户。
    session_id:
        会话主键。
    virtual_path:
        会话内完整路径（含文件名）。

    Returns
    -------
    AgentArtifact | None
        命中的有效产物；不存在或已失效返回 None。
    """
    return AgentArtifact.objects.filter(
        user=user,
        session_id=session_id,
        virtual_path=str(virtual_path),
        status__in=ACTIVE_STATUSES,
    ).first()


def list_session_files_under_prefix(
    user, session_id, path_prefix: str, *, limit: int = 1000,
) -> list[AgentArtifact]:
    """列出虚拟路径落在某前缀下的全部有效产物（目录级联操作用）。"""
    return list(
        AgentArtifact.objects.filter(
            user=user,
            session_id=session_id,
            virtual_path__startswith=str(path_prefix),
            status__in=ACTIVE_STATUSES,
        ).order_by("virtual_path")[:max(1, int(limit))]
    )


def update_artifact_content(
    artifact_id,
    *,
    expected_version: int,
    size_bytes: int,
    sha256: str,
    content_type: str | None = None,
) -> AgentArtifact:
    """按版本覆写产物内容元数据（对象已由调用方原子替换）。"""
    with transaction.atomic():
        artifact = AgentArtifact.objects.select_for_update().filter(pk=artifact_id).first()
        if artifact is None:
            raise NotFound(f"临时文件不存在: {artifact_id}")
        if int(artifact.version or 1) != int(expected_version):
            raise VersionConflict("制品版本冲突")
        artifact.size_bytes = int(size_bytes)
        artifact.sha256 = str(sha256)
        if content_type is not None:
            artifact.content_type = str(content_type)[:120]
        artifact.version = F("version") + 1
        artifact.save(update_fields=["size_bytes", "sha256", "version", "updated_at"])
        if content_type is not None:
            artifact.save(update_fields=["content_type", "updated_at"])
        artifact.refresh_from_db()
    return artifact


def update_artifact_location(
    artifact_id, *, expected_version: int, object_key: str, virtual_path: str, file_name: str,
) -> AgentArtifact:
    """按版本改写产物的对象键与虚拟路径（移动/重命名用，对象已复制到位）。"""
    with transaction.atomic():
        artifact = AgentArtifact.objects.select_for_update().filter(pk=artifact_id).first()
        if artifact is None:
            raise NotFound(f"临时文件不存在: {artifact_id}")
        if int(artifact.version or 1) != int(expected_version):
            raise VersionConflict("制品版本冲突")
        artifact.object_key = str(object_key)
        artifact.virtual_path = str(virtual_path)
        artifact.file_name = str(file_name)[:255]
        artifact.version = F("version") + 1
        artifact.save(update_fields=["object_key", "virtual_path", "file_name", "version", "updated_at"])
        artifact.refresh_from_db()
    return artifact


__all__ = [
    "ACTIVE_STATUSES",
    "ARTIFACT_TTL_HOURS",
    "DELETABLE_STATUSES",
    "MAX_ARTIFACT_BYTES",
    "MAX_USER_ARTIFACTS",
    "MAX_USER_ARTIFACT_BYTES",
    "SESSION_SEGMENT",
    "WORKSPACE_ROOT",
    "artifact_object_key",
    "count_artifacts",
    "create_artifact",
    "delete_artifact_row",
    "find_session_file",
    "get_artifact",
    "list_artifacts",
    "list_session_files_under_prefix",
    "session_workspace_prefix",
    "total_active_bytes",
    "transition_artifact",
    "update_artifact_content",
    "update_artifact_location",
]