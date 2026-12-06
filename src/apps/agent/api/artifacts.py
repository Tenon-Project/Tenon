"""产物与工作区 API。

配额、文件名净化、大小校验都在 `services.artifacts` 里；这里只做参数
装配与错误映射。
"""
from __future__ import annotations

from rest_framework.request import Request

from src.apps.agent import repositories as repo
from src.apps.agent.api.common import (
    conflict,
    current_user,
    invalid,
    not_found,
)
from src.apps.agent.services import artifacts as artifact_service
from src.util.response_serializers import api_success


def artifacts(request: Request):
    """列出或创建当前用户的临时产物。

    Parameters
    ----------
    request:
        GET 列出；POST 发起上传。

    Returns
    -------
    Response
        产物列表或带上传授权的产物。
    """
    user = current_user(request)
    if request.method.upper() == "GET":
        records = repo.list_artifacts(user)
        return api_success({
            "list": [artifact_service.artifact_payload(item) for item in records],
            "maxPage": 1,
            "currentPage": 1,
        })

    data = request.validated_data
    try:
        artifact, upload = artifact_service.initiate_upload(
            user,
            file_name=str(data.get("file_name") or ""),
            content_type=str(data.get("content_type") or ""),
            size_bytes=int(data.get("size_bytes") or 0),
            session_id=str(data.get("session_id") or ""),
            idempotency_key=str(data.get("idempotency_key") or ""),
        )
    except artifact_service.ArtifactValidationError as error:
        return invalid(str(error))
    return api_success({
        "artifact": artifact_service.artifact_payload(artifact),
        "upload": dict(upload),
    })


def artifact_complete(request: Request, artifact_uuid: str):
    """校验对象存储内容后完成上传。"""
    user = current_user(request)
    try:
        completed = artifact_service.complete_upload(
            user, artifact_uuid, expected_version=int(request.validated_data["expected_version"]),
        )
    except repo.NotFound as error:
        return not_found(str(error))
    except repo.VersionConflict as error:
        return conflict(str(error))
    except artifact_service.ArtifactValidationError as error:
        return invalid(str(error))
    return api_success(artifact_service.artifact_payload(completed))


def artifact_detail(request: Request, artifact_uuid: str):
    """读取（含下载授权）或删除单个产物。"""
    user = current_user(request)
    method = request.method.upper()
    if method == "GET":
        try:
            artifact, download_url = artifact_service.issue_download_ticket(user, artifact_uuid)
        except repo.NotFound as error:
            return not_found(str(error))
        except artifact_service.ArtifactValidationError as error:
            return invalid(str(error))
        payload = artifact_service.artifact_payload(artifact)
        if download_url:
            payload["download_url"] = download_url
        return api_success(payload)

    if method != "DELETE":
        return invalid("请求方法无效")
    try:
        deleted, cleanup_ok = artifact_service.delete_upload(
            user, artifact_uuid, expected_version=int(request.validated_data["expected_version"]),
        )
    except repo.NotFound as error:
        return not_found(str(error))
    except repo.VersionConflict as error:
        return conflict(str(error))
    except artifact_service.ArtifactValidationError as error:
        return invalid(str(error))
    payload = artifact_service.artifact_payload(deleted)
    payload["cleanup_pending"] = not cleanup_ok
    return api_success(payload)


def session_workspace(request: Request, session_id: str):
    """读取或清空某个会话的临时工作区。

    只返回该会话的产物；跨会话访问由会话归属校验挡住。
    """
    user = current_user(request)
    try:
        session = repo.get_session(user, session_id)
    except repo.NotFound as error:
        return not_found(str(error))
    if session.state != "open":
        return not_found("会话不存在或不可用")

    method = request.method.upper()
    if method == "GET":
        records = repo.list_artifacts(user, session_id=session.pk)
        return api_success({
            "list": [
                {
                    "artifact_id": item.artifact_uuid,
                    "name": item.file_name,
                    # 会话工作区文件的虚拟路径；用户直传的扁平文件为空串。
                    "path": item.virtual_path or "",
                    "content_type": item.content_type,
                    "size_bytes": int(item.size_bytes or 0),
                    "status": item.status,
                    "created_at": item.created_at.isoformat() if item.created_at else "",
                    "version": int(item.version or 1),
                }
                for item in records
            ],
            "maxPage": 1,
            "currentPage": 1,
            "total_bytes": sum(int(item.size_bytes or 0) for item in records),
        })

    if method == "DELETE":
        return api_success(artifact_service.clear_session_workspace(user, session.pk))

    return invalid("不支持的方法")


__all__ = [
    "artifact_complete",
    "artifact_detail",
    "artifacts",
    "session_workspace",
]