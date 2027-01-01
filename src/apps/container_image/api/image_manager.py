import json
import posixpath
import re
import secrets
import uuid
from base64 import b64decode
from datetime import timedelta
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID
from django.db import IntegrityError, transaction
from django.db.models import Count, Q
from django.http import HttpRequest, HttpResponse
from django.utils import timezone
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.audit.actions import write_registered_audit
from src.apps.container_image.models import (
    ContainerImage,
    ContainerImageArtifact,
    ContainerImageBuildContext,
    ContainerImageBuildContextVersion,
    ContainerImageBuildTask,
    ContainerImageImportTask,
    ContainerImagePushSession,
)
from src.apps.container_image.services import build_context_service, build_service
from src.apps.container_image.utils.importer import start_import_task
from src.apps.container_image.utils.public_registry import RegistryImportError, default_target_from_source, parse_image_reference
from src.apps.container_image.utils.registry_storage import (
    calculate_registry_image_size,
    get_registry_base_url,
    get_registry_config,
    get_registry_push_reference,
    repository_manifest_tag_current_link,
    registry_blob_object,
    repository_manifest_revision_link,
)
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_MANAGE_CONTAINER_IMAGE
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_CONTAINER_ALREADY_EXISTS, MSG_CONTAINER_ARCH_UNSUPPORTED, MSG_CONTAINER_ARTIFACT_CONFIRMED, MSG_CONTAINER_ARTIFACT_DIGEST_INVALID, MSG_CONTAINER_ARTIFACT_FILE_NAME_INVALID, MSG_CONTAINER_ARTIFACT_NOT_FOUND, MSG_CONTAINER_ARTIFACT_NOT_UPLOADED, MSG_CONTAINER_ARTIFACT_OBJECT_EXISTS, MSG_CONTAINER_ARTIFACT_SIZE_INVALID, MSG_CONTAINER_ARTIFACT_TYPE_UNSUPPORTED, MSG_CONTAINER_AUTH_MODE_UNSUPPORTED, MSG_CONTAINER_CREATED, MSG_CONTAINER_DELETED, MSG_CONTAINER_DIGEST_INVALID, MSG_CONTAINER_DISABLED, MSG_CONTAINER_ID_INVALID, MSG_CONTAINER_IMPORT_TASK_CREATED, MSG_CONTAINER_IMPORT_TASK_RETRIED, MSG_CONTAINER_IMPORT_TASK_RETRY_NOT_ALLOWED, MSG_CONTAINER_MANIFEST_NOT_FOUND, MSG_CONTAINER_METADATA_SYNCED, MSG_CONTAINER_S3_CREDENTIALS_FAILED, MSG_CONTAINER_NAME_TOO_LONG, MSG_CONTAINER_NOT_FOUND, MSG_CONTAINER_NOT_PUBLISHED, MSG_CONTAINER_NO_UPLOADED_ARTIFACTS, MSG_CONTAINER_PUBLISHED, MSG_CONTAINER_PULL_SESSION_CREATED, MSG_CONTAINER_PUSH_SESSION_CREATED, MSG_CONTAINER_PUSH_SESSION_REVOKED, MSG_CONTAINER_REPOSITORY_INVALID, MSG_CONTAINER_SESSION_ID_INVALID, MSG_CONTAINER_SESSION_NOT_FOUND, MSG_CONTAINER_SOURCE_REF_INVALID, MSG_CONTAINER_SOURCE_UNSUPPORTED, MSG_CONTAINER_STATUS_UNSUPPORTED, MSG_CONTAINER_TAG_INVALID, MSG_CONTAINER_TARGET_REPO_INVALID, MSG_CONTAINER_TARGET_TAG_INVALID, MSG_CONTAINER_TASK_ID_INVALID, MSG_CONTAINER_TASK_NOT_FOUND, MSG_CONTAINER_UPDATED, MSG_JSON_PARSE_FAILED, MSG_S3_SIZE_CHECK_FAILED, MSG_S3_UNAVAILABLE, MSG_S3_UPLOAD_AUTH_FAILED, MSG_PARAMS_INCOMPLETE
from src.util.logger import Log
from src.util.s3Utils import (
    S3StorageUnavailable,
    delete_s3_objects_by_prefix,
    file_exists_in_s3,
    get_s3_bucket,
    get_s3_public_base_url,
    get_s3_client,
    get_s3_sts_credentials,
    get_presigned_put_url,
    ensure_bucket_exists,
    read_s3_object_text,
)
from src.util.pageUtils import get_max_page
from src.util.requestUtils import get_user_id_from_request
IMAGE_OBJECT_ROOT = "container-images"
UPLOAD_URL_EXPIRES = 6 * 60 * 60
STS_EXPIRES = 6 * 60 * 60
MAX_STS_EXPIRES = 12 * 60 * 60
PUSH_SESSION_EXPIRES = 60 * 60
MAX_PUSH_SESSION_EXPIRES = 6 * 60 * 60
PULL_SESSION_EXPIRES = 10 * 60
MAX_PULL_SESSION_EXPIRES = 60 * 60
NAME_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,254}$")
TAG_RE = re.compile(r"^[a-zA-Z0-9._-]{1,128}$")
DIGEST_RE = re.compile(r"^(sha256:)?[a-fA-F0-9]{64}$")
ARCH_VALUES = {item[0] for item in ContainerImage.ARCH_CHOICES}
STATUS_VALUES = {item[0] for item in ContainerImage.STATUS_CHOICES}
SOURCE_VALUES = {item[0] for item in ContainerImage.SOURCE_CHOICES}
ARTIFACT_TYPES = {item[0] for item in ContainerImageArtifact.TYPE_CHOICES}
IMPORT_STATUS_VALUES = {item[0] for item in ContainerImageImportTask.STATUS_CHOICES}


def _write_container_audit(action_id: str, user, content: str, **payload):
    """写入容器镜像模块已注册的审计事件。

    Args:
        action_id: 审计动作 ID。
        user: 操作用户实例。
        content: 审计摘要文本。
        **payload: 结构化审计附加字段。

    Returns:
        审计发布结果。
    """
    return write_registered_audit(
        action_id=action_id,
        actor=user,
        content=content,
        payload=payload,
    )


def _load_json(req: HttpRequest):
    """读取经序列化器校验后的请求体数据。

    Args:
        req: HTTP/DRF 请求对象。

    Returns:
        校验后的请求字典；解析失败时返回 ``None``。
    """
    try:
        return req.validated_data
    except Exception as e:
        Log.warning(f"请求体 JSON 解析失败: {e}")
        return None
def _normalize_digest(digest: str | None) -> str:
    """规范化镜像摘要格式并统一小写与 ``sha256:`` 前缀。

    Args:
        digest: 原始摘要字符串。

    Returns:
        规范化后的摘要字符串；为空时返回空串。
    """
    digest = (digest or '').strip()
    if not digest:
        return ''
    if digest.startswith('sha256:'):
        return digest.lower()
    return f"sha256:{digest.lower()}"
def _validate_digest(digest: str | None) -> bool:
    """校验镜像摘要是否符合 ``sha256`` 64 位十六进制格式。

    Args:
        digest: 待校验摘要字符串。

    Returns:
        空值或格式合法返回 ``True``，否则返回 ``False``。
    """
    if not digest:
        return True
    return bool(DIGEST_RE.match(digest))
def _safe_file_name(name: str) -> bool:
    """校验制品文件名不包含路径分隔符或特殊目录项。

    Args:
        name: 待校验文件名。

    Returns:
        文件名安全返回 ``True``，否则返回 ``False``。
    """
    return bool(name and len(name) <= 255 and '/' not in name and '\\' not in name and name not in ('.', '..'))
def _safe_repository(repository: str) -> bool:
    """校验仓库地址格式不包含协议或路径穿越片段。

    Args:
        repository: 待校验仓库地址。

    Returns:
        仓库地址合法返回 ``True``，否则返回 ``False``。
    """
    if not repository or not NAME_RE.match(repository) or '://' in repository:
        return False
    parts = repository.split('/')
    return all(part and part not in ('.', '..') for part in parts)
def _safe_source_reference(source_reference: str) -> bool:
    """通过引用解析器校验公网源镜像引用合法性。

    Args:
        source_reference: 待校验公网镜像引用。

    Returns:
        引用合法返回 ``True``，否则返回 ``False``。
    """
    try:
        parse_image_reference(source_reference)
        return True
    except RegistryImportError:
        return False
def _image_object_prefix(image_id: str) -> str:
    """生成容器镜像在 S3 对象存储中的前缀路径。

    Args:
        image_id: 镜像 ID 字符串。

    Returns:
        对象前缀路径。
    """
    return f"{IMAGE_OBJECT_ROOT}/{image_id}/"
def _artifact_object_name(image: ContainerImage, artifact_type: str, file_name: str) -> str:
    """拼接镜像制品在 S3 中的对象键名。

    Args:
        image: 所属容器镜像实例。
        artifact_type: 制品类型目录名。
        file_name: 制品文件名。

    Returns:
        完整对象键名。
    """
    return posixpath.join(image.object_prefix.rstrip('/'), artifact_type, file_name)
def _image_to_dict(image: ContainerImage, include_artifacts: bool = False) -> dict:
    """将容器镜像模型序列化为接口响应字典。

    Args:
        image: 目标容器镜像实例。
        include_artifacts: 是否一并包含关联制品列表。

    Returns:
        镜像信息字典。
    """
    description_key = ""
    description_params = {}
    if not image.description and image.source_type == "public_pull":
        description_key = "containerImages.descriptions.publicPull"
        description_params = {"source": image.source_reference}
    elif not image.description and image.source_type == "docker_push":
        description_key = "containerImages.descriptions.dockerPush"
    data = {
        "id": str(image.id),
        "name": image.name,
        "repository": image.repository,
        "tag": image.tag,
        "architecture": image.architecture,
        "digest": image.digest,
        "media_type": image.media_type,
        "source_type": image.source_type,
        "source_reference": image.source_reference,
        "registry_path": image.registry_path,
        "platforms": image.platforms,
        "description": image.description,
        "descriptionKey": description_key,
        "descriptionParams": description_params,
        "status": image.status,
        "total_size": image.total_size,
        "push_reference": get_registry_push_reference(image.repository, image.tag),
        "object_prefix": image.object_prefix,
        "manifest_object": image.manifest_object,
        "config_object": image.config_object,
        "immutable": image.immutable,
        "scan_status": image.scan_status,
        "scan_timestamp": image.scan_timestamp,
        "total_vulnerabilities": image.total_vulnerabilities,
        "critical_count": image.critical_count,
        "high_count": image.high_count,
        "medium_count": image.medium_count,
        "low_count": image.low_count,
        "created_at": image.created_at,
        "updated_at": image.updated_at,
        "creator": {
            "id": image.creator.id,
            "user_name": image.creator.userName,
        } if image.creator else None,
        "artifact_count": image.artifacts.count(),
        "uploaded_artifact_count": image.artifacts.filter(uploaded=True).count(),
    }
    if include_artifacts:
        data["artifacts"] = [_artifact_to_dict(item) for item in image.artifacts.all()]
    return data
def _import_task_to_dict(task: ContainerImageImportTask) -> dict:
    """将公网导入任务模型序列化为接口响应字典。

    Args:
        task: 目标导入任务实例。

    Returns:
        导入任务信息字典。
    """
    progress = task.progress or {}
    return {
        "id": str(task.id),
        "source_reference": task.source_reference,
        "target_repository": task.target_repository,
        "target_tag": task.target_tag,
        "architecture": task.architecture,
        "status": task.status,
        "progress": progress,
        "error_message": task.error_message,
        "errorKey": progress.get("errorKey") or "",
        "errorParams": progress.get("errorParams") or {},
        "image_id": str(task.image_id) if task.image_id else None,
        "registry_account_id": task.registry_account_id if task.registry_account else None,
        "registry_account_name": task.registry_account.name if task.registry_account else None,
        "creator": {
            "id": task.creator.id,
            "user_name": task.creator.userName,
        } if task.creator else None,
        "created_at": task.created_at,
        "started_at": task.started_at,
        "finished_at": task.finished_at,
    }


def _build_context_source_summary(url: str) -> str:
    """构建任务摘要仅展示来源，不回显 URL 查询签名及认证信息。"""
    try:
        parsed = urlsplit(url)
        return urlunsplit((parsed.scheme, parsed.netloc.rsplit("@", 1)[-1], parsed.path, "", ""))
    except ValueError:
        return ""


def _build_task_to_dict(task: ContainerImageBuildTask, *, summary: bool = False) -> dict:
    """将构建任务模型序列化为接口响应字典。

    Args:
        task: 目标构建任务实例。
        summary: 是否排除源码正文并隐藏下载签名。

    Returns:
        构建任务信息字典。
    """
    progress = task.progress or {}
    build_context_version = task.build_context_version
    build_context = build_context_version.context if build_context_version else None
    return {
        "id": str(task.id),
        "context_url": (_build_context_source_summary(task.context_url) if not build_context_version else "") if summary else task.context_url,
        "dockerfile": task.dockerfile,
        "target_repository": task.target_repository,
        "target_tag": task.target_tag,
        "architecture": task.architecture,
        "runner": task.runner,
        "node_uuid": task.node_uuid,
        "group_id": task.group_id,
        "status": task.status,
        "cancel_requested": task.cancel_requested,
        "progress": progress,
        "error_message": task.error_message,
        "errorKey": progress.get("errorKey") or "",
        "errorParams": progress.get("errorParams") or {},
        "image_id": str(task.image_id) if task.image_id else None,
        "build_context_version_id": str(task.build_context_version_id) if task.build_context_version_id else "",
        "build_context": build_context_service.context_to_dict(build_context, summary=summary) if build_context else None,
        "build_context_version": build_context_service.version_to_dict(build_context_version, summary=summary) if build_context_version else None,
        "creator": {
            "id": task.creator.id,
            "user_name": task.creator.userName,
        } if task.creator else None,
        "created_at": task.created_at,
        "started_at": task.started_at,
        "finished_at": task.finished_at,
    }


def _push_session_to_dict(session: ContainerImagePushSession, password: str | None = None) -> dict:
    """将 Push 临时会话序列化为响应字典，仅在显式传入时包含明文密码。

    Args:
        session: 目标会话实例。
        password: 新签发时返回给调用方的明文密码，可为空。

    Returns:
        Push 会话信息字典。
    """
    registry_config = get_registry_config()
    push_reference = get_registry_push_reference(session.repository, session.tag) if session.repository and session.tag else ""
    login_command = f"docker login {registry_config['host']} -u {session.username} --password-stdin"
    data = {
        "id": str(session.id),
        "repository": session.repository,
        "tag": session.tag,
        "architecture": session.architecture,
        "purpose": session.purpose,
        "auto_scope": session.auto_scope,
        "published_pushes": session.published_pushes,
        "username": session.username,
        "status": session.status,
        "expires_at": session.expires_at,
        "last_used_at": session.last_used_at,
        "created_at": session.created_at,
        "registry_host": registry_config["host"],
        "registry_url": get_registry_base_url(),
        "push_reference": push_reference,
        "commands": [login_command] + (
            [f"docker push {push_reference}"] if push_reference else []
        ) if session.auto_scope else [
            login_command, f"docker tag nginx:latest {push_reference}", f"docker push {push_reference}",
        ],
    }
    if password is not None:
        data["password"] = password
    return data
def _pull_session_to_dict(session: ContainerImagePushSession, password: str) -> dict:
    """将 Pull 临时会话及其明文密码序列化为响应字典。

    Args:
        session: 目标会话实例。
        password: 本次签发的明文密码。

    Returns:
        Pull 会话信息字典。
    """
    registry_config = get_registry_config()
    image_reference = get_registry_push_reference(session.repository, session.tag)
    return {
        "id": str(session.id),
        "repository": session.repository,
        "tag": session.tag,
        "architecture": session.architecture,
        "purpose": session.purpose,
        "username": session.username,
        "password": password,
        "registry_host": registry_config["host"],
        "registry_url": get_registry_base_url(),
        "image": image_reference,
        "push_reference": image_reference,
        "expires_at": session.expires_at,
    }
def _artifact_to_dict(artifact: ContainerImageArtifact) -> dict:
    """将镜像制品模型序列化为接口响应字典。

    Args:
        artifact: 目标制品实例。

    Returns:
        制品信息字典。
    """
    return {
        "id": str(artifact.id),
        "image_id": str(artifact.image_id),
        "artifact_type": artifact.artifact_type,
        "file_name": artifact.file_name,
        "object_name": artifact.object_name,
        "digest": artifact.digest,
        "media_type": artifact.media_type,
        "size": artifact.size,
        "uploaded": artifact.uploaded,
        "created_at": artifact.created_at,
        "updated_at": artifact.updated_at,
    }
def _get_image_or_response(image_id: str):
    """按 UUID 查询容器镜像，失败时返回对应错误响应。

    Args:
        image_id: 镜像 ID 字符串。

    Returns:
        ``(image, None)`` 或 ``(None, error_response)`` 二元组。
    """
    try:
        UUID(str(image_id))
    except (TypeError, ValueError):
        return None, api_fail(message=i18n_text(MSG_CONTAINER_ID_INVALID, fallback="镜像ID格式不正确"), http_status=400)
    image = ContainerImage.objects.filter(id=image_id).first()
    if not image:
        return None, api_fail(message=i18n_text(MSG_CONTAINER_NOT_FOUND, fallback="镜像不存在"), http_status=404)
    return image, None
def _parse_positive_int(value, default: int, maximum: int | None = None) -> int:
    """将输入解析为正整数，非法或非正值时回退默认值并应用上限。

    Args:
        value: 待解析原始值。
        default: 解析失败或非正值时的默认值。
        maximum: 可选最大值上限。

    Returns:
        规范化后的正整数。
    """
    try:
        number = int(value)
    except (TypeError, ValueError):
        number = default
    if number <= 0:
        number = default
    if maximum is not None and number > maximum:
        number = maximum
    return number
def _hash_push_password(password: str, salt: str) -> str:
    """使用 HMAC-SHA512 计算临时仓库会话密码哈希。

    Args:
        password: 明文密码。
        salt: 随机盐字符串。

    Returns:
        十六进制哈希值。
    """
    import hashlib
    import hmac

    return hmac.new(salt.encode('utf-8'), password.encode('utf-8'), hashlib.sha512).hexdigest()


def issue_pull_session_for_image(
    image: ContainerImage,
    *,
    expires: int = PULL_SESSION_EXPIRES,
    creator=None,
    purpose: str = "pull",
) -> tuple[ContainerImagePushSession, str]:
    """为指定镜像签发短期拉取会话并返回明文密码。

    Args:
        image: 目标容器镜像实例。
        expires: 会话有效期秒数。
        creator: 发起签发的用户实例。
        purpose: 会话用途，默认 ``pull``。

    Returns:
        ``(session, plaintext_password)`` 二元组。
    """
    username = f"pull_{secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:24]}"
    password = secrets.token_urlsafe(36)
    salt = secrets.token_hex(16)
    hashed_password = _hash_push_password(password, salt)
    session = ContainerImagePushSession.objects.create(
        repository=image.repository,
        tag=image.tag,
        architecture=image.architecture,
        purpose=purpose,
        username=username,
        password_hash=hashed_password,
        password_salt=salt,
        expires_at=timezone.now() + timedelta(seconds=expires),
        creator=creator,
    )
    return session, password


def _decode_basic_auth(auth_header: str) -> tuple[str, str] | tuple[None, None]:
    """解析 HTTP ``Basic`` 认证头中的用户名和密码。

    Args:
        auth_header: ``Authorization`` 请求头值。

    Returns:
        ``(username, password)`` 二元组；格式无效时返回 ``(None, None)``。
    """
    if not auth_header or not auth_header.startswith("Basic "):
        return None, None
    try:
        decoded = b64decode(auth_header.split(" ", 1)[1].strip()).decode("utf-8")
    except Exception:
        return None, None
    username, separator, password = decoded.partition(":")
    if not separator:
        return None, None
    return username, password
def _registry_repository_from_request(request: HttpRequest) -> str:
    """从反向代理透传的 Registry 请求 URI 中提取仓库路径。

    Args:
        request: HTTP 请求对象。

    Returns:
        提取到的仓库名；未匹配时返回空字符串。
    """
    uri = request.META.get("HTTP_X_ORIGINAL_URI") or request.META.get("REQUEST_URI") or ""
    match = re.match(r"^/v2/(.+?)/(?:blobs|manifests|tags|referrers)(?:/|$)", uri)
    return match.group(1) if match else ""
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_images(request: HttpRequest) -> HttpResponse:
    """分页查询容器镜像列表。

    Args:
        request: HTTP 请求对象。

    Returns:
        包含分页镜像列表的 API 响应。
    """
    page = _parse_positive_int(request.query_params.get("page"), 1)
    page_size = _parse_positive_int(request.query_params.get("pageSize"), 20, 100)
    search = (request.query_params.get("search") or "").strip()
    status = (request.query_params.get("status") or "").strip()
    architecture = (request.query_params.get("architecture") or "").strip()
    source_type = (request.query_params.get("source_type") or "").strip()
    queryset = ContainerImage.objects.select_related('creator').annotate(
        _artifact_count=Count('artifacts'),
        _uploaded_artifact_count=Count('artifacts', filter=Q(artifacts__uploaded=True)),
    )
    if search:
        queryset = queryset.filter(
            Q(repository__icontains=search) |
            Q(name__icontains=search) |
            Q(tag__icontains=search)
        )
    if status in STATUS_VALUES:
        queryset = queryset.filter(status=status)
    if architecture in ARCH_VALUES:
        queryset = queryset.filter(architecture=architecture)
    if source_type in SOURCE_VALUES:
        queryset = queryset.filter(source_type=source_type)
    queryset = queryset.order_by("-created_at")
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    page_content = [_image_to_dict(image) for image in queryset[start:end]]
    return api_success(data={
        "maxPage": get_max_page(total, page_size),
        "currentPage": page,
        "list": page_content,
    })
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def create_image(request: HttpRequest) -> HttpResponse:
    """校验参数并创建容器镜像元数据记录。

    Args:
        request: HTTP 请求对象。

    Returns:
        新建容器镜像详情或校验错误响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    name = (req_json.get("name") or "").strip()
    repository = (req_json.get("repository") or "").strip()
    tag = (req_json.get("tag") or "latest").strip()
    architecture = (req_json.get("architecture") or "x86_64").strip()
    digest = _normalize_digest(req_json.get("digest"))
    description = (req_json.get("description") or "").strip()
    source_type = (req_json.get("source_type") or "manual").strip()
    source_reference = (req_json.get("source_reference") or "").strip()
    if not name or not repository or not tag:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if len(name) > 255:
        return api_fail(message=i18n_text(MSG_CONTAINER_NAME_TOO_LONG, fallback="镜像名称过长"))
    if not _safe_repository(repository):
        return api_fail(message=i18n_text(MSG_CONTAINER_REPOSITORY_INVALID, fallback="仓库地址格式不正确"))
    if not TAG_RE.match(tag):
        return api_fail(message=i18n_text(MSG_CONTAINER_TAG_INVALID, fallback="镜像标签格式不正确"))
    if architecture not in ARCH_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARCH_UNSUPPORTED, fallback="镜像架构不支持"))
    if not _validate_digest(digest):
        return api_fail(message=i18n_text(MSG_CONTAINER_DIGEST_INVALID, fallback="镜像摘要格式不正确"))
    if source_type not in SOURCE_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_SOURCE_UNSUPPORTED, fallback="镜像来源不支持"))
    user = get_user_by_id(get_user_id_from_request(request))
    # `id` 在 ContainerImageCreateSerializer 中是可选字段；调用方未提供时生成新 UUID，
    # 若直接下标读取会把合法请求误变为 500 错误。
    image_id = req_json.get("id")
    try:
        image_uuid = UUID(str(image_id)) if image_id else uuid.uuid4()
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_CONTAINER_ID_INVALID, fallback="镜像ID格式不正确"))
    try:
        with transaction.atomic():
            image = ContainerImage.objects.create(
                id=image_uuid,
                name=name,
                repository=repository,
                tag=tag,
                architecture=architecture,
                digest=digest,
                source_type=source_type,
                source_reference=source_reference,
                description=description,
                object_prefix=_image_object_prefix(str(image_uuid)),
                creator=user,
            )
    except IntegrityError:
        return api_fail(message=i18n_text(MSG_CONTAINER_ALREADY_EXISTS, fallback="同仓库、标签、架构的镜像已存在"), http_status=409)
    default_audit_publisher.write_audit(user, "创建镜像", "容器镜像管理", f"{repository}:{tag} ({architecture})")
    return api_success(data=_image_to_dict(image), message=i18n_text(MSG_CONTAINER_CREATED, fallback="镜像已创建"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_image_detail(request: HttpRequest, image_id: str) -> HttpResponse:
    """获取容器镜像详情及其全部制品记录。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        镜像详情 API 响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    data = _image_to_dict(image, include_artifacts=True)
    if request.GET.get("include_layers") == "true" or request.GET.get("include_layers") == "1":
        from src.apps.container_image.services.image_layers import describe_image_layers
        data["layer_info"] = describe_image_layers(image, request.GET.get("platform_digest", ""))
    return api_success(data=data)
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def update_image(request: HttpRequest, image_id: str) -> HttpResponse:
    """校验并更新容器镜像的元数据字段。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        更新后的镜像详情或错误响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    if "name" in req_json:
        image.name = (req_json.get("name") or "").strip()
    if "repository" in req_json:
        image.repository = (req_json.get("repository") or "").strip()
    if "tag" in req_json:
        image.tag = (req_json.get("tag") or "").strip()
    if "description" in req_json:
        image.description = (req_json.get("description") or "").strip()
    if "architecture" in req_json:
        image.architecture = (req_json.get("architecture") or "").strip()
    if "digest" in req_json:
        image.digest = _normalize_digest(req_json.get("digest"))
    if "source_type" in req_json:
        image.source_type = (req_json.get("source_type") or "").strip()
    if "source_reference" in req_json:
        image.source_reference = (req_json.get("source_reference") or "").strip()
    if "status" in req_json:
        image.status = (req_json.get("status") or "").strip()
    if not image.name or not image.repository or not image.tag:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if len(image.name) > 255:
        return api_fail(message=i18n_text(MSG_CONTAINER_NAME_TOO_LONG, fallback="镜像名称过长"))
    if not _safe_repository(image.repository):
        return api_fail(message=i18n_text(MSG_CONTAINER_REPOSITORY_INVALID, fallback="仓库地址格式不正确"))
    if not TAG_RE.match(image.tag):
        return api_fail(message=i18n_text(MSG_CONTAINER_TAG_INVALID, fallback="镜像标签格式不正确"))
    if image.architecture not in ARCH_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARCH_UNSUPPORTED, fallback="镜像架构不支持"))
    if image.status not in STATUS_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_STATUS_UNSUPPORTED, fallback="镜像状态不支持"))
    if image.source_type not in SOURCE_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_SOURCE_UNSUPPORTED, fallback="镜像来源不支持"))
    if not _validate_digest(image.digest):
        return api_fail(message=i18n_text(MSG_CONTAINER_DIGEST_INVALID, fallback="镜像摘要格式不正确"))
    try:
        image.save()
    except IntegrityError:
        return api_fail(message=i18n_text(MSG_CONTAINER_ALREADY_EXISTS, fallback="同仓库、标签、架构的镜像已存在"), http_status=409)
    default_audit_publisher.write_audit(get_user_by_id(get_user_id_from_request(request)), "更新镜像", "容器镜像管理", f"{image.repository}:{image.tag}")
    return api_success(data=_image_to_dict(image), message=i18n_text(MSG_CONTAINER_UPDATED, fallback="镜像已更新"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def delete_image(request: HttpRequest, image_id: str) -> HttpResponse:
    """删除镜像用 transaction.atomic 保护，外部副作用放 on_commit。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        删除结果 API 响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    user = get_user_by_id(get_user_id_from_request(request))
    image_label = f"{image.repository}:{image.tag}"
    object_prefix = image.object_prefix
    with transaction.atomic():
        # 模型 FK 是 SET_NULL，必须显式删除构建任务，否则会留下指向已删镜像的孤儿记录
        ContainerImageBuildTask.objects.filter(image=image).delete()
        image.delete()
    # 外部副作用放在事务提交后
    transaction.on_commit(lambda: delete_s3_objects_by_prefix(object_prefix))
    default_audit_publisher.write_audit(user, "删除镜像", "容器镜像管理", image_label)
    return api_success(message=i18n_text(MSG_CONTAINER_DELETED, fallback="镜像已删除"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_artifacts(request: HttpRequest, image_id: str) -> HttpResponse:
    """列出指定容器镜像关联的全部制品。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        制品列表 API 响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    return api_success(data=[_artifact_to_dict(item) for item in image.artifacts.all()])
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def create_artifact(request: HttpRequest, image_id: str) -> HttpResponse:
    """登记镜像制品并返回 S3 预签名上传地址。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        制品信息与预签名上传地址响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    artifact_type = (req_json.get("artifact_type") or "layer").strip()
    file_name = (req_json.get("file_name") or "").strip()
    digest = _normalize_digest(req_json.get("digest"))
    media_type = (req_json.get("media_type") or "").strip()
    try:
        size = int(req_json.get("size") or 0)
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_SIZE_INVALID, fallback="制品大小格式不正确"))
    if artifact_type not in ARTIFACT_TYPES:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_TYPE_UNSUPPORTED, fallback="制品类型不支持"))
    if not _safe_file_name(file_name):
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_FILE_NAME_INVALID, fallback="制品文件名格式不正确"))
    if not _validate_digest(digest):
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_DIGEST_INVALID, fallback="制品摘要格式不正确"))
    if size < 0:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_SIZE_INVALID, fallback="制品大小格式不正确"))
    object_name = _artifact_object_name(image, artifact_type, file_name)
    try:
        artifact, _ = ContainerImageArtifact.objects.update_or_create(
            image=image,
            file_name=file_name,
            defaults={
                "artifact_type": artifact_type,
                "object_name": object_name,
                "digest": digest,
                "media_type": media_type,
                "size": size,
                "uploaded": file_exists_in_s3(object_name),
            }
        )
    except IntegrityError:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_OBJECT_EXISTS, fallback="制品对象名已被占用"), http_status=409)
    upload_url = None if artifact.uploaded else get_presigned_put_url(object_name, UPLOAD_URL_EXPIRES)
    if not artifact.uploaded and not upload_url:
        return api_fail(message=i18n_text(MSG_S3_UPLOAD_AUTH_FAILED, fallback="S3存储上传授权生成失败"))
    return api_success(data={
        **_artifact_to_dict(artifact),
        "upload_url": upload_url,
        "exists": artifact.uploaded,
        "expires": UPLOAD_URL_EXPIRES,
    })
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def complete_artifact_upload(request: HttpRequest, image_id: str, artifact_id: str) -> HttpResponse:
    """确认制品已上传到 S3 并原子更新镜像汇总大小与关键对象引用。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。
        artifact_id: 目标制品 ID。

    Returns:
        确认后的制品详情或错误响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    artifact = image.artifacts.filter(id=artifact_id).first()
    if not artifact:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_NOT_FOUND, fallback="制品不存在"), http_status=404)
    object_info = file_exists_in_s3(artifact.object_name)
    if not object_info:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARTIFACT_NOT_UPLOADED, fallback="制品尚未上传到S3存储"))
    info = None
    try:
        from src.util.s3Utils import get_s3_object_info
        info = get_s3_object_info(artifact.object_name)
    except Exception:
        info = None
    if info and artifact.size and info.size != artifact.size:
        return api_fail(message=i18n_text(MSG_S3_SIZE_CHECK_FAILED, fallback="S3存储对象大小校验失败"))
    with transaction.atomic():
        artifact.uploaded = True
        if info:
            artifact.size = info.size
        artifact.save(update_fields=["uploaded", "size", "updated_at"])
        if artifact.artifact_type == "manifest":
            image.manifest_object = artifact.object_name
        if artifact.artifact_type == "config":
            image.config_object = artifact.object_name
        image.total_size = sum(item.size for item in image.artifacts.filter(uploaded=True))
        image.save(update_fields=["manifest_object", "config_object", "total_size", "updated_at"])
    transaction.on_commit(lambda: default_audit_publisher.write_audit(get_user_by_id(get_user_id_from_request(request)), "上传镜像制品", "容器镜像管理", f"{image.repository}:{image.tag} {artifact.file_name}"))
    return api_success(data=_artifact_to_dict(artifact), message=i18n_text(MSG_CONTAINER_ARTIFACT_CONFIRMED, fallback="制品已确认"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def publish_image(request: HttpRequest, image_id: str) -> HttpResponse:
    """校验已上传制品并将镜像状态置为 ``ready``。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        发布后的镜像详情或错误响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    if not image.artifacts.filter(uploaded=True).exists():
        return api_fail(message=i18n_text(MSG_CONTAINER_NO_UPLOADED_ARTIFACTS, fallback="镜像没有已上传制品，不能发布"))
    image.total_size = sum(item.size for item in image.artifacts.filter(uploaded=True))
    image.status = "ready"
    image.save(update_fields=["status", "total_size", "updated_at"])
    default_audit_publisher.write_audit(get_user_by_id(get_user_id_from_request(request)), "发布镜像", "容器镜像管理", f"{image.repository}:{image.tag}")
    return api_success(data=_image_to_dict(image), message=i18n_text(MSG_CONTAINER_PUBLISHED, fallback="镜像已发布"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def disable_image(request: HttpRequest, image_id: str) -> HttpResponse:
    """将指定容器镜像状态置为 ``disabled``。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        禁用后的镜像详情响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    image.status = "disabled"
    image.save(update_fields=["status", "updated_at"])
    default_audit_publisher.write_audit(get_user_by_id(get_user_id_from_request(request)), "禁用镜像", "容器镜像管理", f"{image.repository}:{image.tag}")
    return api_success(data=_image_to_dict(image), message=i18n_text(MSG_CONTAINER_DISABLED, fallback="镜像已禁用"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def issue_s3_credentials(request: HttpRequest) -> HttpResponse:
    """为大流量上传/下载签发限制在镜像对象前缀内的S3存储临时凭证。

    Args:
        request: HTTP 请求对象。

    Returns:
        包含临时凭证与授权前缀信息的 API 响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    image_id = req_json["image_id"]
    mode = (req_json.get("mode") or "download").strip()
    expires = _parse_positive_int(req_json.get("expires"), STS_EXPIRES, MAX_STS_EXPIRES)
    if mode not in ("upload", "download", "readwrite"):
        return api_fail(message=i18n_text(MSG_CONTAINER_AUTH_MODE_UNSUPPORTED, fallback="授权模式不支持"))
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    actions = ["s3:GetObject"]
    if mode in ("upload", "readwrite"):
        actions.extend([
            "s3:PutObject",
            "s3:AbortMultipartUpload",
            "s3:ListMultipartUploadParts",
            "s3:ListBucketMultipartUploads",
        ])
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": actions,
                "Resource": [f"arn:aws:s3:::{get_s3_bucket()}/{image.object_prefix}*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{get_s3_bucket()}"],
                "Condition": {
                    "StringLike": {
                        "s3:prefix": [f"{image.object_prefix}*"]
                    }
                },
            },
        ],
    }
    try:
        credentials = get_s3_sts_credentials(json.dumps(policy), expires)
    except S3StorageUnavailable:
        return api_fail(
            message=i18n_text(MSG_S3_UNAVAILABLE, fallback="当前运行于本地存储模式，S3存储临时凭证不可用，请配置 S3 存储端点"),
            code="S3_UNAVAILABLE",
            http_status=503,
        )
    if not credentials:
        return api_fail(message=i18n_text(MSG_CONTAINER_S3_CREDENTIALS_FAILED, fallback="S3存储临时凭证生成失败"))
    default_audit_publisher.write_audit(
        get_user_by_id(get_user_id_from_request(request)),
        "签发S3存储临时凭证",
        "容器镜像管理",
        f"{image.repository}:{image.tag} mode={mode} expires={expires}",
    )
    return api_success(data={
        "endpoint": get_s3_public_base_url(),
        "bucket": get_s3_bucket(),
        "prefix": image.object_prefix,
        "mode": mode,
        "expires": expires,
        "credentials": credentials,
    })
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_registry_info(request: HttpRequest) -> HttpResponse:
    """返回内置镜像仓库连接地址、存储前缀及示例推送命令。

    Args:
        request: HTTP 请求对象。

    Returns:
        仓库配置信息 API 响应。
    """
    from src.apps.container_image.utils.hub_proxy import default_hub_account
    hub_account = default_hub_account()
    registry_config = get_registry_config()
    try:
        ensure_bucket_exists(get_s3_client())
    except Exception as e:
        Log.warning(f"容器镜像仓库初始化S3存储 bucket失败: {e}")
    sample_repository = (request.query_params.get("repository") or "library/nginx").strip()
    sample_tag = (request.query_params.get("tag") or "latest").strip()
    if not _safe_repository(sample_repository):
        sample_repository = "library/nginx"
    if not TAG_RE.match(sample_tag):
        sample_tag = "latest"
    push_reference = get_registry_push_reference(sample_repository, sample_tag)
    data = {
        "registry_url": get_registry_base_url(),
        "registry_host": registry_config["host"],
        "storage_prefix": registry_config["storage_prefix"] or "/",
        "requires_login": True,
        "auth_configured": bool(hub_account and hub_account.auth_enabled and hub_account.username and hub_account.encrypted_password),
        "sample_repository": sample_repository,
        "sample_tag": sample_tag,
        "push_reference": push_reference,
        "commandKeys": [
            "containerImages.registry.issuePushSessionFirst",
        ],
        "commands": [
            f"docker tag nginx:latest {push_reference}",
            f"docker push {push_reference}",
        ],
        "noteKey": "containerImages.registry.pushNote",
    }
    return api_success(data=data)
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def create_push_session(request: HttpRequest) -> HttpResponse:
    """签发限定仓库和有效期的 Docker Push 临时认证会话。

    Args:
        request: HTTP 请求对象。

    Returns:
        新签发 Push 会话详情（含一次性明文密码）响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    repository = (req_json.get("repository") or "").strip()
    auto_scope = bool(req_json.get("auto_scope"))
    tag = (req_json.get("tag") or "latest").strip()
    architecture = (req_json.get("architecture") or "multi").strip()
    expires = _parse_positive_int(req_json.get("expires"), PUSH_SESSION_EXPIRES, MAX_PUSH_SESSION_EXPIRES)
    if auto_scope:
        expires = PUSH_SESSION_EXPIRES
    if (not repository and not auto_scope) or not tag:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if repository and not _safe_repository(repository):
        return api_fail(message=i18n_text(MSG_CONTAINER_REPOSITORY_INVALID, fallback="仓库地址格式不正确"))
    if not TAG_RE.match(tag):
        return api_fail(message=i18n_text(MSG_CONTAINER_TAG_INVALID, fallback="镜像标签格式不正确"))
    if architecture not in ARCH_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARCH_UNSUPPORTED, fallback="镜像架构不支持"))
    username = f"push_{secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:24]}"
    password = secrets.token_urlsafe(36)
    salt = secrets.token_hex(16)
    hashed_password = _hash_push_password(password, salt)
    user = get_user_by_id(get_user_id_from_request(request))
    if auto_scope and not repository:
        tag = ""
    session = ContainerImagePushSession.objects.create(
        repository=repository,
        tag=tag,
        architecture=architecture,
        purpose="push",
        auto_scope=auto_scope,
        username=username,
        password_hash=hashed_password,
        password_salt=salt,
        expires_at=timezone.now() + timedelta(seconds=expires),
        creator=user,
    )
    default_audit_publisher.write_audit(user, "签发Docker Push临时会话", "容器镜像管理", f"{repository or '(首次推送绑定)'}:{tag} expires={expires}")
    return api_success(
        data=_push_session_to_dict(session, password),
        message=i18n_text(MSG_CONTAINER_PUSH_SESSION_CREATED, fallback="Push临时会话已签发"),
    )
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def create_pull_session(request: HttpRequest) -> HttpResponse:
    """为已发布镜像签发短期 Docker Pull 临时认证会话。

    Args:
        request: HTTP 请求对象。

    Returns:
        新签发 Pull 会话详情响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    image_id = req_json["image_id"]
    image = None
    if image_id:
        image, response = _get_image_or_response(image_id)
        if response:
            return response
    else:
        repository = (req_json.get("repository") or "").strip()
        tag = (req_json.get("tag") or "latest").strip()
        if not repository or not tag:
            return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
        if not _safe_repository(repository):
            return api_fail(message=i18n_text(MSG_CONTAINER_REPOSITORY_INVALID, fallback="仓库地址格式不正确"))
        if not TAG_RE.match(tag):
            return api_fail(message=i18n_text(MSG_CONTAINER_TAG_INVALID, fallback="镜像标签格式不正确"))
        image = ContainerImage.objects.filter(repository=repository, tag=tag, status="ready").first()
        if not image:
            return api_fail(message=i18n_text(MSG_CONTAINER_NOT_PUBLISHED, fallback="镜像不存在或尚未发布"), http_status=404)
    if image.status != "ready":
        return api_fail(message=i18n_text(MSG_CONTAINER_NOT_PUBLISHED, fallback="镜像尚未发布，不能分发"), http_status=400)
    expires = _parse_positive_int(req_json.get("expires"), PULL_SESSION_EXPIRES, MAX_PULL_SESSION_EXPIRES)
    username = f"pull_{secrets.token_urlsafe(18).replace('-', '').replace('_', '')[:24]}"
    password = secrets.token_urlsafe(36)
    salt = secrets.token_hex(16)
    hashed_password = _hash_push_password(password, salt)
    user = get_user_by_id(get_user_id_from_request(request))
    session = ContainerImagePushSession.objects.create(
        repository=image.repository,
        tag=image.tag,
        architecture=image.architecture,
        purpose="pull",
        username=username,
        password_hash=hashed_password,
        password_salt=salt,
        expires_at=timezone.now() + timedelta(seconds=expires),
        creator=user,
    )
    default_audit_publisher.write_access_log(get_user_id_from_request(request), request, "容器镜像管理", f"签发Pull临时会话: {image.repository}:{image.tag}")
    return api_success(
        data=_pull_session_to_dict(session, password),
        message=i18n_text(MSG_CONTAINER_PULL_SESSION_CREATED, fallback="Pull临时会话已签发"),
    )
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_push_sessions(request: HttpRequest) -> HttpResponse:
    """分页查询 Docker Push/Pull 临时会话列表。

    Args:
        request: HTTP 请求对象。

    Returns:
        临时会话分页列表响应。
    """
    page = _parse_positive_int(request.query_params.get("page"), 1)
    page_size = _parse_positive_int(request.query_params.get("pageSize"), 10, 50)
    queryset = ContainerImagePushSession.objects.select_related('creator').all().order_by("-created_at")
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    return api_success(data={
        "maxPage": get_max_page(total, page_size),
        "currentPage": page,
        "list": [_push_session_to_dict(session) for session in queryset[start:end]],
    })
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def revoke_push_session(request: HttpRequest, session_id: str) -> HttpResponse:
    """撤销指定的 Docker 临时会话。

    Args:
        request: HTTP 请求对象。
        session_id: 目标会话 ID。

    Returns:
        已撤销会话响应。
    """
    try:
        UUID(str(session_id))
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_CONTAINER_SESSION_ID_INVALID, fallback="会话ID格式不正确"), http_status=400)
    session = ContainerImagePushSession.objects.filter(id=session_id).first()
    if not session:
        return api_fail(message=i18n_text(MSG_CONTAINER_SESSION_NOT_FOUND, fallback="会话不存在"), http_status=404)
    session.status = "revoked"
    session.save(update_fields=["status"])
    default_audit_publisher.write_audit(get_user_by_id(get_user_id_from_request(request)), "撤销Docker Push临时会话", "容器镜像管理", f"{session.repository}:{session.tag}")
    return api_success(data=_push_session_to_dict(session), message=i18n_text(MSG_CONTAINER_PUSH_SESSION_REVOKED, fallback="Push临时会话已撤销"))
def registry_auth_request(request: HttpRequest) -> HttpResponse:
    """校验反向代理发起的 Docker Registry auth_request 请求。

    Args:
        request: HTTP 请求对象。

    Returns:
        校验通过返回 204，否则返回 401 或 403 响应。
    """
    username, password = _decode_basic_auth(request.META.get("HTTP_AUTHORIZATION", ""))
    if not username or not password:
        response = HttpResponse(status=401)
        response["WWW-Authenticate"] = 'Basic realm="Tenon Container Registry"'
        return response
    session = ContainerImagePushSession.objects.filter(username=username, status="active").first()
    now = timezone.now()
    if not session or session.expires_at < now:
        if session and session.status == "active":
            session.status = "expired"
            session.save(update_fields=["status"])
        response = HttpResponse(status=401)
        response["WWW-Authenticate"] = 'Basic realm="Tenon Container Registry"'
        return response
    if not secrets.compare_digest(session.password_hash, _hash_push_password(password, session.password_salt)):
        return HttpResponse(status=403)
    if session.auto_scope:
        from src.apps.container_image.services.auto_push import authorize_auto_push
        return authorize_auto_push(session, request)
    repository = _registry_repository_from_request(request)
    if repository and repository != session.repository:
        return HttpResponse(status=403)
    method = request.META.get("HTTP_X_ORIGINAL_METHOD") or request.method
    if session.purpose == "pull" and method.upper() not in {"GET", "HEAD"}:
        return HttpResponse(status=403)
    session.last_used_at = now
    session.save(update_fields=["last_used_at"])
    response = HttpResponse(status=204)
    response["X-Registry-Repository"] = session.repository
    return response


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_push_session(request: HttpRequest, session_id: str) -> HttpResponse:
    try:
        UUID(str(session_id))
    except (TypeError, ValueError):
        return HttpResponse(status=404)
    session = ContainerImagePushSession.objects.filter(id=session_id, creator_id=get_user_id_from_request(request)).first()
    if not session or session.purpose != "push":
        return HttpResponse(status=404)
    if session.status == "active" and session.expires_at <= timezone.now():
        session.status = "expired"
    return api_success(data=_push_session_to_dict(session))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def create_import_task(request: HttpRequest) -> HttpResponse:
    """创建公网镜像拉取导入任务并在后台启动执行。

    Args:
        request: HTTP 请求对象。

    Returns:
        新建导入任务详情响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    source_reference = (req_json.get("source_reference") or req_json.get("source") or "").strip()
    if not source_reference:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    from src.apps.container_image.utils.hub_proxy import HUB_REGISTRY, default_hub_account, registry_account_matches
    hub_account = default_hub_account()
    use_hub_proxy = bool(hub_account and hub_account.proxy_url)
    try:
        parsed_source = parse_image_reference(source_reference, hub_proxy=use_hub_proxy)
        default_repository, default_tag = default_target_from_source(source_reference, hub_proxy=use_hub_proxy)
    except RegistryImportError as e:
        return api_fail(message=i18n_text(e.msg_key, fallback=str(e), **(e.msg_params or {})))
    target_repository = (req_json.get("target_repository") or default_repository).strip()
    target_tag = (req_json.get("target_tag") or default_tag or "latest").strip()
    architecture = (req_json.get("architecture") or "multi").strip()
    if not _safe_repository(target_repository):
        return api_fail(message=i18n_text(MSG_CONTAINER_TARGET_REPO_INVALID, fallback="目标仓库地址格式不正确"))
    if not TAG_RE.match(target_tag):
        return api_fail(message=i18n_text(MSG_CONTAINER_TARGET_TAG_INVALID, fallback="目标标签格式不正确"))
    if architecture not in ARCH_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARCH_UNSUPPORTED, fallback="镜像架构不支持"))
    user = get_user_by_id(get_user_id_from_request(request))
    registry_account = None
    registry_account_id = req_json.get("registry_account_id")
    if registry_account_id:
        from src.apps.container_image.models import DockerRegistryAccount
        try:
            registry_account = DockerRegistryAccount.objects.get(id=int(registry_account_id))
        except (DockerRegistryAccount.DoesNotExist, TypeError, ValueError):
            return api_fail(message="选定仓库账户不存在", http_status=400)
        if not registry_account_matches(parsed_source["registry"], registry_account):
            return api_fail(message="选定仓库账户与源镜像仓库地址不匹配", http_status=400)
    elif parsed_source["registry"] == HUB_REGISTRY and hub_account and (hub_account.proxy_url or hub_account.auth_enabled):
        registry_account = hub_account
    task = ContainerImageImportTask.objects.create(
        source_reference=source_reference,
        target_repository=target_repository,
        target_tag=target_tag,
        architecture=architecture,
        creator=user,
        registry_account=registry_account,
        progress={"stage": "pending", "stageKey": "containerImages.importStage.pending", "current": 0, "total": 0},
    )
    start_import_task(task)
    default_audit_publisher.write_audit(user, "公网拉取镜像", "容器镜像管理", f"{source_reference} -> {target_repository}:{target_tag}")
    return api_success(data=_import_task_to_dict(task), message=i18n_text(MSG_CONTAINER_IMPORT_TASK_CREATED, fallback="公网拉取任务已创建"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_import_tasks(request: HttpRequest) -> HttpResponse:
    """分页查询公网镜像导入任务列表。

    Args:
        request: HTTP 请求对象。

    Returns:
        导入任务分页列表响应。
    """
    page = _parse_positive_int(request.query_params.get("page"), 1)
    page_size = _parse_positive_int(request.query_params.get("pageSize"), 10, 50)
    status = (request.query_params.get("status") or "").strip()
    queryset = ContainerImageImportTask.objects.select_related('creator').all()
    if status in IMPORT_STATUS_VALUES:
        queryset = queryset.filter(status=status)
    queryset = queryset.order_by("-created_at")
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    return api_success(data={
        "maxPage": get_max_page(total, page_size),
        "currentPage": page,
        "list": [_import_task_to_dict(task) for task in queryset[start:end]],
    })
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_import_task(request: HttpRequest, task_id: str) -> HttpResponse:
    """获取指定公网镜像导入任务详情。

    Args:
        request: HTTP 请求对象。
        task_id: 导入任务 ID。

    Returns:
        导入任务详情响应。
    """
    try:
        UUID(str(task_id))
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_CONTAINER_TASK_ID_INVALID, fallback="任务ID格式不正确"), http_status=400)
    task = ContainerImageImportTask.objects.filter(id=task_id).first()
    if not task:
        return api_fail(message=i18n_text(MSG_CONTAINER_TASK_NOT_FOUND, fallback="任务不存在"), http_status=404)
    return api_success(data=_import_task_to_dict(task))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def retry_import_task(request: HttpRequest, task_id: str) -> HttpResponse:
    """在事务内重置失败的导入任务并在提交后重新拉取。

    Args:
        request: HTTP 请求对象。
        task_id: 导入任务 ID。

    Returns:
        重置后的任务详情或冲突响应。
    """
    try:
        UUID(str(task_id))
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_CONTAINER_TASK_ID_INVALID, fallback="任务ID格式不正确"), http_status=400)

    with transaction.atomic():
        task = ContainerImageImportTask.objects.select_for_update().filter(id=task_id).first()
        if not task:
            return api_fail(message=i18n_text(MSG_CONTAINER_TASK_NOT_FOUND, fallback="任务不存在"), http_status=404)
        if task.status != "failed":
            return api_fail(
                message=i18n_text(MSG_CONTAINER_IMPORT_TASK_RETRY_NOT_ALLOWED, fallback="只有失败的拉取任务可以重试"),
                http_status=409,
            )

        task.status = "pending"
        task.error_message = ""
        task.started_at = None
        task.finished_at = None
        task.image = None
        task.progress = {"stage": "pending", "stageKey": "containerImages.importStage.pending", "current": 0, "total": 0}
        task.save(update_fields=["status", "error_message", "started_at", "finished_at", "image", "progress"])
        transaction.on_commit(lambda task_id=str(task.id): start_import_task(ContainerImageImportTask(id=task_id)))

    task.refresh_from_db()
    user = get_user_by_id(get_user_id_from_request(request))
    default_audit_publisher.write_audit(user, "重试公网拉取镜像", "容器镜像管理", f"{task.source_reference} -> {task.target_repository}:{task.target_tag}")
    return api_success(data=_import_task_to_dict(task), message=i18n_text(MSG_CONTAINER_IMPORT_TASK_RETRIED, fallback="公网拉取任务已重新开始"))
@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def sync_pushed_image(request: HttpRequest) -> HttpResponse:
    """根据 Registry S3 对象内容同步已推送镜像的元数据与制品记录。

    Args:
        request: HTTP 请求对象。

    Returns:
        同步后的镜像详情响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    repository = (req_json.get("repository") or "").strip()
    tag = (req_json.get("tag") or "latest").strip()
    architecture = (req_json.get("architecture") or "multi").strip()
    digest = _normalize_digest(req_json.get("digest"))
    media_type = (req_json.get("media_type") or "application/vnd.docker.distribution.manifest.v2+json").strip()
    description = (req_json.get("description") or "").strip()
    if not repository or not tag:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not _safe_repository(repository):
        return api_fail(message=i18n_text(MSG_CONTAINER_REPOSITORY_INVALID, fallback="仓库地址格式不正确"))
    if not TAG_RE.match(tag):
        return api_fail(message=i18n_text(MSG_CONTAINER_TAG_INVALID, fallback="镜像标签格式不正确"))
    if architecture not in ARCH_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARCH_UNSUPPORTED, fallback="镜像架构不支持"))
    if digest and not _validate_digest(digest):
        return api_fail(message=i18n_text(MSG_CONTAINER_DIGEST_INVALID, fallback="镜像摘要格式不正确"))
    registry_config = get_registry_config()
    # Legacy clients may still call this route. Never manufacture a ready
    # record from user-entered metadata or a globally existing unrelated blob.
    manifest_object = repository_manifest_tag_current_link(repository, tag)
    actual_digest = read_s3_object_text(manifest_object, max_bytes=128) or ""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", actual_digest) or (digest and digest != actual_digest):
        return api_fail(message=i18n_text(MSG_CONTAINER_MANIFEST_NOT_FOUND, fallback="Registry中未找到该摘要对应的Manifest"))
    digest = actual_digest
    from src.apps.container_image.services.auto_push import _metadata
    try:
        metadata = _metadata(repository, digest)
    except (FileNotFoundError, ValueError, KeyError, TypeError, OSError):
        return api_fail(message=i18n_text(MSG_CONTAINER_MANIFEST_NOT_FOUND, fallback="Registry中未找到该摘要对应的Manifest"))
    architecture = metadata["architecture"]
    media_type = metadata["media_type"]
    total_size = metadata["total_size"]
    manifest_object = repository_manifest_revision_link(repository, digest)
    user = get_user_by_id(get_user_id_from_request(request))
    with transaction.atomic():
        image = ContainerImage.objects.filter(repository=repository, tag=tag, architecture=architecture).first()
        if not image:
            image_id = uuid.uuid4()
            image = ContainerImage.objects.create(
                id=image_id,
                name=repository.split("/")[-1],
                repository=repository,
                tag=tag,
                architecture=architecture,
                object_prefix=_image_object_prefix(str(image_id)),
                creator=user,
            )
        elif not image.object_prefix:
            image.object_prefix = _image_object_prefix(str(image.id))
        image.digest = digest
        image.media_type = media_type
        image.platforms = metadata["platforms"]
        image.config_object = metadata["config_object"]
        image.source_type = "docker_push"
        image.source_reference = get_registry_push_reference(repository, tag)
        base_prefix = f"{registry_config['storage_prefix']}/" if registry_config["storage_prefix"] else ""
        image.registry_path = f"{base_prefix}docker/registry/v2/repositories/{repository}"
        image.description = description
        image.status = "ready"
        image.total_size = total_size
        image.manifest_object = manifest_object
        image.save()
        if digest and manifest_object:
            ContainerImageArtifact.objects.update_or_create(
                image=image,
                file_name=digest.replace(":", "_"),
                defaults={
                    "artifact_type": "manifest",
                    "object_name": registry_blob_object(digest),
                    "digest": digest,
                    "media_type": media_type,
                    "size": total_size,
                    "uploaded": True,
                },
            )
    transaction.on_commit(lambda: default_audit_publisher.write_audit(user, "同步Docker Push镜像", "容器镜像管理", f"{repository}:{tag}"))
    return api_success(data=_image_to_dict(image, include_artifacts=True), message=i18n_text(MSG_CONTAINER_METADATA_SYNCED, fallback="镜像元数据已同步"))


def _user_is_admin(user) -> bool:
    """判断用户是否属于未禁用的管理员或超级管理员权限组。

    Args:
        user: 用户模型实例。

    Returns:
        属于管理员组返回 ``True``，否则返回 ``False``。
    """
    if not user:
        return False
    try:
        from src.apps.permission_manager.models import UserGroupMembership
        return UserGroupMembership.objects.filter(
            user=user,
            group__key__in=("super_admin", "admin"),
            group__disable=False,
        ).exists()
    except Exception:
        return False


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def toggle_image_immutable(request: HttpRequest, image_id: str) -> HttpResponse:
    """由管理员设置或切换镜像标签的不可变保护标记。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        更新后的镜像详情或权限错误响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    user = get_user_by_id(get_user_id_from_request(request))
    if not _user_is_admin(user):
        return api_fail(message="仅管理员可修改镜像不可变标记", http_status=403)
    req_json = _load_json(request) or {}
    raw_value = req_json.get("immutable")
    if raw_value is None:
        new_value = not image.immutable
    elif isinstance(raw_value, bool):
        new_value = raw_value
    elif isinstance(raw_value, str):
        new_value = raw_value.strip().lower() in {"1", "true", "yes", "on"}
    else:
        new_value = bool(raw_value)
    image.immutable = new_value
    image.save(update_fields=["immutable", "updated_at"])
    _write_container_audit(
        "container_image.image.immutable.toggle",
        user,
        f"{image.repository}:{image.tag} -> immutable={new_value}",
        image_id=str(image.id),
        immutable=new_value,
    )
    return api_success(
        data=_image_to_dict(image),
        message=("镜像已设为不可变标签" if new_value else "镜像已取消不可变标签"),
    )


def _get_build_task_or_response(task_id: str):
    """按 UUID 查询构建任务，失败时返回对应错误响应。

    Args:
        task_id: 构建任务 ID 字符串。

    Returns:
        ``(task, None)`` 或 ``(None, error_response)`` 二元组。
    """
    try:
        UUID(str(task_id))
    except (TypeError, ValueError):
        return None, api_fail(
            message=i18n_text(MSG_CONTAINER_TASK_ID_INVALID, fallback="任务ID格式不正确"),
            http_status=400,
        )
    task = ContainerImageBuildTask.objects.select_related(
        "creator",
        "image",
        "build_context_version",
        "build_context_version__context",
    ).filter(id=task_id).first()
    if not task:
        return None, api_fail(
            message=i18n_text(MSG_CONTAINER_TASK_NOT_FOUND, fallback="任务不存在"),
            http_status=404,
        )
    return task, None


def _get_build_context_or_response(context_id: str, *, context_only: bool = False):
    """按 UUID 查询 Build Context，失败时返回对应错误响应。

    Args:
        context_id: Build Context ID 字符串。
        context_only: 仅查询上下文标识，供版本接口校验归属。

    Returns:
        ``(context, None)`` 或 ``(None, error_response)`` 二元组。
    """
    try:
        UUID(str(context_id))
    except (TypeError, ValueError):
        return None, api_fail(message="Build Context ID格式不正确", http_status=400)
    queryset = ContainerImageBuildContext.objects.all()
    if context_only:
        queryset = queryset.only("id")
    else:
        queryset = queryset.select_related("creator", "latest_version", "latest_version__creator")
    context = queryset.filter(id=context_id).first()
    if not context:
        return None, api_fail(message="Build Context不存在", http_status=404)
    return context, None


def _get_build_context_version_or_response(context_id: str, version_id: str):
    """查询属于指定 Build Context 的版本记录，失败时返回错误响应。

    Args:
        context_id: Build Context ID 字符串。
        version_id: 版本 ID 字符串。

    Returns:
        ``(version, None)`` 或 ``(None, error_response)`` 二元组。
    """
    context, response = _get_build_context_or_response(context_id, context_only=True)
    if response:
        return None, response
    try:
        UUID(str(version_id))
    except (TypeError, ValueError):
        return None, api_fail(message="版本ID格式不正确", http_status=400)
    version = ContainerImageBuildContextVersion.objects.select_related("creator", "context").filter(
        id=version_id,
        context_id=context.id,
    ).first()
    if not version:
        return None, api_fail(message="Build Context版本不存在", http_status=404)
    return version, None


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_build_tasks(request: HttpRequest) -> HttpResponse:
    """分页查询 Docker Build 构建任务列表。

    Args:
        request: HTTP 请求对象。

    Returns:
        构建任务分页列表响应。
    """
    page = _parse_positive_int(request.query_params.get("page"), 1)
    page_size = _parse_positive_int(request.query_params.get("pageSize"), 10, 50)
    status = (request.query_params.get("status") or "").strip()
    summary = (request.query_params.get("summary") or "").strip().lower() in {"1", "true", "yes"}
    queryset = ContainerImageBuildTask.objects.select_related(
        "creator",
        "image",
        "build_context_version",
        "build_context_version__context",
        "build_context_version__creator",
        "build_context_version__context__creator",
        "build_context_version__context__latest_version",
        "build_context_version__context__latest_version__creator",
    ).all()
    if summary:
        queryset = queryset.defer(
            "build_context_version__dockerfile_content",
            "build_context_version__manifest",
            "build_context_version__context__latest_version__dockerfile_content",
            "build_context_version__context__latest_version__manifest",
        )
    if status:
        queryset = queryset.filter(status=status)
    queryset = queryset.order_by("-created_at")
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    rows = list(queryset[start:end])
    if not summary and any(
        task.context_url != _build_context_source_summary(task.context_url) for task in rows
    ):
        default_audit_publisher.write_access_log(get_user_id_from_request(request), request, "容器镜像管理", "查看含原始下载地址的构建任务")
    return api_success(data={
        "maxPage": get_max_page(total, page_size),
        "currentPage": page,
        "list": [_build_task_to_dict(task, summary=summary) for task in rows],
    })


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def create_build_task(request: HttpRequest) -> HttpResponse:
    """校验参数并创建 Docker Build 任务，提交后异步投递执行。

    Args:
        request: HTTP 请求对象。

    Returns:
        新建构建任务详情或错误响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    target_repository = (req_json.get("target_repository") or "").strip()
    target_tag = (req_json.get("target_tag") or "latest").strip()
    architecture = (req_json.get("architecture") or "multi").strip()
    runner = (req_json.get("runner") or "panel").strip()
    node_uuid = (req_json.get("node_uuid") or "").strip()
    group_id = req_json.get("group_id")
    context_url = (req_json.get("context_url") or "").strip()
    dockerfile = (req_json.get("dockerfile") or "Dockerfile").strip()
    build_context_version_id = (req_json.get("build_context_version_id") or "").strip()

    if not target_repository or not target_tag:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not _safe_repository(target_repository):
        return api_fail(message=i18n_text(MSG_CONTAINER_TARGET_REPO_INVALID, fallback="目标仓库地址格式不正确"))
    if not TAG_RE.match(target_tag):
        return api_fail(message=i18n_text(MSG_CONTAINER_TARGET_TAG_INVALID, fallback="目标标签格式不正确"))
    if architecture not in ARCH_VALUES:
        return api_fail(message=i18n_text(MSG_CONTAINER_ARCH_UNSUPPORTED, fallback="镜像架构不支持"))
    if runner not in {"panel", "node", "cluster"}:
        return api_fail(message="不支持的构建运行位置")
    if runner == "node" and not node_uuid:
        return api_error(message="未指定构建节点")
    if runner == "cluster" and not group_id:
        return api_error(message="未指定构建集群")

    version_obj = None
    if build_context_version_id:
        try:
            UUID(str(build_context_version_id))
        except (TypeError, ValueError):
            return api_fail(message="Build Context版本ID格式不正确", http_status=400)
        version_obj = ContainerImageBuildContextVersion.objects.filter(id=build_context_version_id).first()
        if not version_obj:
            return api_fail(message="Build Context版本不存在", http_status=404)
        if version_obj.status != "ready":
            return api_fail(message="Build Context版本尚未就绪", http_status=409)
        try:
            context_url = build_context_service.get_build_context_url(version_obj)
        except build_context_service.BuildContextError as exc:
            return api_fail(message=str(exc))
        if version_obj.dockerfile:
            dockerfile = version_obj.dockerfile
    else:
        if not context_url:
            return api_error(message="未提供 Build Context URL 或版本ID")
        try:
            build_service.validate_context_url(context_url)
        except build_service.ContainerImageBuildError as exc:
            return api_fail(message=str(exc))
    try:
        dockerfile = build_service.validate_dockerfile_path(dockerfile)
    except build_service.ContainerImageBuildError as exc:
        return api_fail(message=str(exc))

    user = get_user_by_id(get_user_id_from_request(request))
    try:
        with transaction.atomic():
            task = ContainerImageBuildTask.objects.create(
                context_url=context_url,
                dockerfile=dockerfile,
                target_repository=target_repository,
                target_tag=target_tag,
                architecture=architecture,
                runner=runner,
                node_uuid=node_uuid,
                group_id=group_id if isinstance(group_id, int) else (int(group_id) if group_id else None),
                build_context_version=version_obj,
                creator=user,
                progress={"stage": "pending", "stageKey": "containerImages.buildStage.pending", "current": 0, "total": 3},
            )
            # on_commit 必须在 atomic 块内注册，否则回调会立即执行而不是等提交
            transaction.on_commit(lambda task_id=str(task.id): _start_build_task_async(task_id))
            _write_container_audit(
                "container_image.build.create",
                user,
                f"{target_repository}:{target_tag} ({architecture})",
                task_id=str(task.id),
                target_repository=target_repository,
                target_tag=target_tag,
                architecture=architecture,
            )
    except IntegrityError as exc:
        Log.error(f"创建 Docker Build 任务失败: {exc}")
        return api_fail(message="创建 Docker Build 任务失败")
    except (TypeError, ValueError) as exc:
        return api_fail(message=str(exc))

    return api_success(data=_build_task_to_dict(task), message="Docker Build 任务已创建")


def _start_build_task_async(task_id: str) -> None:
    """优先将构建任务入队 worker，失败时回退到本地守护线程执行。

    Args:
        task_id: 构建任务 ID。
    """
    task_id_str = str(task_id)
    try:
        from src.apps.workers.task_queue import TaskQueue
        from src.apps.container_image.tasks import CONTAINER_IMAGE_BUILD_TASK_TYPE, CONTAINER_IMAGE_QUEUE
        TaskQueue.enqueue(
            queue=CONTAINER_IMAGE_QUEUE,
            task_type=CONTAINER_IMAGE_BUILD_TASK_TYPE,
            payload={"task_id": task_id_str},
            idempotency_key=f"container_image_build:{task_id_str}",
        )
    except Exception as exc:
        Log.warning(f"Docker Build 任务入队失败，回退到本地线程: {exc}")
        import threading
        thread = threading.Thread(
            target=build_service.run_build_task,
            args=(task_id_str,),
            name=f"container-image-build-{task_id_str}",
            daemon=True,
        )
        thread.start()


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_build_task(request: HttpRequest, task_id: str) -> HttpResponse:
    """获取指定 Docker Build 构建任务详情。

    Args:
        request: HTTP 请求对象。
        task_id: 构建任务 ID。

    Returns:
        构建任务详情响应。
    """
    task, response = _get_build_task_or_response(task_id)
    if response:
        return response
    return api_success(data=_build_task_to_dict(task))


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def retry_build_task(request: HttpRequest, task_id: str) -> HttpResponse:
    """重置失败或已取消的构建任务并在事务提交后重新入队。

    Args:
        request: HTTP 请求对象。
        task_id: 构建任务 ID。

    Returns:
        重置后的构建任务详情响应。
    """
    try:
        UUID(str(task_id))
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_CONTAINER_TASK_ID_INVALID, fallback="任务ID格式不正确"), http_status=400)
    with transaction.atomic():
        task = ContainerImageBuildTask.objects.select_for_update().filter(id=task_id).first()
        if not task:
            return api_fail(message=i18n_text(MSG_CONTAINER_TASK_NOT_FOUND, fallback="任务不存在"), http_status=404)
        if task.status not in {"failed", "canceled"}:
            return api_fail(message="只有失败或已取消的构建任务可以重试", http_status=409)
        task.status = "pending"
        task.cancel_requested = False
        task.error_message = ""
        task.started_at = None
        task.finished_at = None
        task.image = None
        task.progress = {"stage": "pending", "stageKey": "containerImages.buildStage.pending", "current": 0, "total": 3}
        task.save(update_fields=["status", "cancel_requested", "error_message", "started_at", "finished_at", "image", "progress"])
        transaction.on_commit(lambda task_id=str(task.id): _start_build_task_async(task_id))
    task.refresh_from_db()
    user = get_user_by_id(get_user_id_from_request(request))
    _write_container_audit(
        "container_image.build.retry",
        user,
        f"{task.target_repository}:{task.target_tag}",
        task_id=str(task.id),
        target_repository=task.target_repository,
        target_tag=task.target_tag,
    )
    return api_success(data=_build_task_to_dict(task), message="Docker Build 任务已重新开始")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def cancel_build_task(request: HttpRequest, task_id: str) -> HttpResponse:
    """请求取消尚未结束的 Docker Build 任务。

    Args:
        request: HTTP 请求对象。
        task_id: 构建任务 ID。

    Returns:
        更新后的构建任务详情响应。
    """
    try:
        UUID(str(task_id))
    except (TypeError, ValueError):
        return api_fail(message=i18n_text(MSG_CONTAINER_TASK_ID_INVALID, fallback="任务ID格式不正确"), http_status=400)
    user = get_user_by_id(get_user_id_from_request(request))
    with transaction.atomic():
        task = ContainerImageBuildTask.objects.select_for_update().filter(id=task_id).first()
        if not task:
            return api_fail(message=i18n_text(MSG_CONTAINER_TASK_NOT_FOUND, fallback="任务不存在"), http_status=404)
        if task.status in {"success", "failed", "canceled"}:
            return api_fail(message="任务已结束，不能取消", http_status=409)
        task.cancel_requested = True
        task.canceled_by = user
        if task.status == "pending":
            task.status = "canceled"
            task.finished_at = timezone.now()
            task.save(update_fields=["status", "cancel_requested", "canceled_by", "finished_at"])
        else:
            task.save(update_fields=["cancel_requested", "canceled_by"])
    task.refresh_from_db()
    _write_container_audit(
        "container_image.build.cancel",
        user,
        f"{task.target_repository}:{task.target_tag}",
        task_id=str(task.id),
        target_repository=task.target_repository,
        target_tag=task.target_tag,
    )
    return api_success(data=_build_task_to_dict(task), message="Docker Build 任务已请求取消")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_build_target_nodes(request: HttpRequest) -> HttpResponse:
    """列出当前在线且可选作构建目标的节点列表。

    Args:
        request: HTTP 请求对象。

    Returns:
        在线节点列表响应。
    """
    from src.apps.node_manager.models import Node, Node_BaseInfo
    online_uuids = set(
        Node_BaseInfo.objects.filter(online=True).values_list("node__uuid", flat=True)
    )
    nodes = Node.objects.filter(uuid__in=online_uuids).only("uuid", "name", "description")
    data = [
        {
            "uuid": str(node.uuid),
            "name": node.name,
            "description": node.description or "",
            "online": True,
        }
        for node in nodes
    ]
    return api_success(data=data)


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_build_target_groups(request: HttpRequest) -> HttpResponse:
    """列出可选作集群构建目标的节点组列表。

    Args:
        request: HTTP 请求对象。

    Returns:
        节点组列表响应。
    """
    from src.apps.group.manager.models import Node_Group
    groups = Node_Group.objects.all().only("id", "name", "description")
    data = [
        {
            "id": group.id,
            "name": group.name,
            "description": group.description or "",
        }
        for group in groups
    ]
    return api_success(data=data)


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_build_contexts(request: HttpRequest) -> HttpResponse:
    """分页查询 Build Context 列表。

    Args:
        request: HTTP 请求对象。

    Returns:
        Build Context 分页列表响应。
    """
    page = _parse_positive_int(request.query_params.get("page"), 1)
    page_size = _parse_positive_int(request.query_params.get("pageSize"), 10, 50)
    search = (request.query_params.get("search") or "").strip()
    summary = (request.query_params.get("summary") or "").strip().lower() in {"1", "true", "yes"}
    queryset = ContainerImageBuildContext.objects.select_related("creator", "latest_version", "latest_version__creator").all()
    if summary:
        queryset = queryset.defer("latest_version__dockerfile_content", "latest_version__manifest")
    if search:
        queryset = queryset.filter(Q(name__icontains=search) | Q(description__icontains=search))
    queryset = queryset.order_by("name")
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    return api_success(data={
        "maxPage": get_max_page(total, page_size),
        "currentPage": page,
        "list": [build_context_service.context_to_dict(item, summary=summary) for item in queryset[start:end]],
    })


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def create_build_context(request: HttpRequest) -> HttpResponse:
    """创建新的 Build Context 及其元数据。

    Args:
        request: HTTP 请求对象。

    Returns:
        新建 Build Context 详情响应。
    """
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    user = get_user_by_id(get_user_id_from_request(request))
    try:
        context = build_context_service.create_context(
            name=req_json.get("name") or "",
            description=req_json.get("description") or "",
            default_branch=req_json.get("default_branch") or "main",
            default_dockerfile=req_json.get("default_dockerfile") or "Dockerfile",
            creator=user,
        )
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    _write_container_audit(
        "container_image.context.create",
        user,
        context.name,
        context_id=str(context.id),
        name=context.name,
    )
    return api_success(data=build_context_service.context_to_dict(context), message="Build Context 已创建")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_build_context(request: HttpRequest, context_id: str) -> HttpResponse:
    """获取指定 Build Context 详情。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        Build Context 详情响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    return api_success(data=build_context_service.context_to_dict(context))


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def update_build_context(request: HttpRequest, context_id: str) -> HttpResponse:
    """更新指定 Build Context 的配置字段。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        更新后的 Build Context 详情响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    try:
        context = build_context_service.update_context(
            context,
            name=req_json.get("name"),
            description=req_json.get("description"),
            default_branch=req_json.get("default_branch"),
            default_dockerfile=req_json.get("default_dockerfile"),
        )
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    user = get_user_by_id(get_user_id_from_request(request))
    _write_container_audit(
        "container_image.context.update",
        user,
        context.name,
        context_id=str(context.id),
        name=context.name,
    )
    return api_success(data=build_context_service.context_to_dict(context), message="Build Context 已更新")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def delete_build_context(request: HttpRequest, context_id: str) -> HttpResponse:
    """删除指定 Build Context 记录及本地裸 Git 仓库。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        删除结果响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    name = context.name
    user = get_user_by_id(get_user_id_from_request(request))
    build_context_service.delete_context(context)
    _write_container_audit(
        "container_image.context.delete",
        user,
        name,
        context_id=str(context.id),
        name=name,
    )
    return api_success(message="Build Context 已删除")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_build_context_versions(request: HttpRequest, context_id: str) -> HttpResponse:
    """分页查询指定 Build Context 的版本历史。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        版本分页列表响应。
    """
    context, response = _get_build_context_or_response(context_id, context_only=True)
    if response:
        return response
    page = _parse_positive_int(request.query_params.get("page"), 1)
    page_size = _parse_positive_int(request.query_params.get("pageSize"), 10, 50)
    status = (request.query_params.get("status") or "").strip()
    summary = (request.query_params.get("summary") or "").strip().lower() in {"1", "true", "yes"}
    queryset = context.versions.select_related("creator").order_by("-created_at")
    if summary:
        queryset = queryset.defer("dockerfile_content", "manifest")
    if status:
        queryset = queryset.filter(status=status)
    total = queryset.count()
    start = (page - 1) * page_size
    end = start + page_size
    return api_success(data={
        "maxPage": get_max_page(total, page_size),
        "currentPage": page,
        "list": [build_context_service.version_to_dict(item, summary=summary) for item in queryset[start:end]],
    })


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_build_context_version(request: HttpRequest, context_id: str, version_id: str) -> HttpResponse:
    """获取指定 Build Context 版本详情，可选包含下载地址。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。
        version_id: 版本 ID。

    Returns:
        版本详情响应。
    """
    version, response = _get_build_context_version_or_response(context_id, version_id)
    if response:
        return response
    include_url = (request.query_params.get("include_url") or request.query_params.get("includeUrl") or "").strip().lower() in {"1", "true", "yes"}
    return api_success(data=build_context_service.version_to_dict(version, include_url=include_url))


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def prepare_build_context_directory_upload(request: HttpRequest, context_id: str) -> HttpResponse:
    """创建待上传目录归档版本并签发预签名上传地址。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        包含上传地址与版本信息的响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    user = get_user_by_id(get_user_id_from_request(request))
    try:
        result = build_context_service.prepare_directory_upload(
            context,
            version=req_json.get("version") or "",
            branch=req_json.get("branch"),
            dockerfile=req_json.get("dockerfile"),
            commit_message=req_json.get("commit_message") or "",
            creator=user,
        )
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    _write_container_audit(
        "container_image.context.upload.prepare",
        user,
        f"{context.name} {result['version']['version']}",
        context_id=str(context.id),
        version=result["version"]["version"],
    )
    return api_success(data=result, message="目录上传地址已签发")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def commit_build_context_directory_upload(request: HttpRequest, context_id: str) -> HttpResponse:
    """确认目录归档已上传并启动版本物化任务。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        已提交版本详情响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    version_id = (req_json.get("version_id") or "").strip()
    if not version_id:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    version, response = _get_build_context_version_or_response(context_id, version_id)
    if response:
        return response
    try:
        version = build_context_service.commit_directory_upload(version)
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    user = get_user_by_id(get_user_id_from_request(request))
    _write_container_audit(
        "container_image.context.upload.commit",
        user,
        f"{context.name} {version.version}",
        context_id=str(context.id),
        version_id=str(version.id),
        version=version.version,
    )
    return api_success(data=build_context_service.version_to_dict(version), message="目录上传已提交，正在物化")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def commit_build_context_editor(request: HttpRequest, context_id: str) -> HttpResponse:
    """提交在线编辑的 Dockerfile 内容生成新版本。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        新建版本详情响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    user = get_user_by_id(get_user_id_from_request(request))
    try:
        version = build_context_service.create_editor_version(
            context,
            version=req_json.get("version") or "",
            branch=req_json.get("branch"),
            dockerfile=req_json.get("dockerfile") or context.default_dockerfile,
            dockerfile_content=req_json.get("dockerfile_content") or "",
            commit_message=req_json.get("commit_message") or "",
            creator=user,
        )
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    _write_container_audit(
        "container_image.context.editor.commit",
        user,
        f"{context.name} {version.version}",
        context_id=str(context.id),
        version_id=str(version.id),
        version=version.version,
    )
    return api_success(data=build_context_service.version_to_dict(version), message="编辑器版本已提交，正在物化")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def list_build_context_files(request: HttpRequest, context_id: str) -> HttpResponse:
    """列出 Build Context 指定引用中的文件清单。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        文件列表响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    ref = (request.query_params.get("ref") or "").strip()
    try:
        result = build_context_service.list_context_files(context, ref=ref)
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    return api_success(data=result)


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def read_build_context_file(request: HttpRequest, context_id: str) -> HttpResponse:
    """读取 Build Context 指定引用下的文本文件内容。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        文件内容响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    path = (request.query_params.get("path") or "").strip()
    ref = (request.query_params.get("ref") or "").strip()
    if not path:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    try:
        result = build_context_service.read_context_file(context, path=path, ref=ref)
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    return api_success(data=result)


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def commit_build_context_files(request: HttpRequest, context_id: str) -> HttpResponse:
    """提交多文件增改删变更生成 Build Context 新版本。

    Args:
        request: HTTP 请求对象。
        context_id: Build Context ID。

    Returns:
        新建版本详情响应。
    """
    context, response = _get_build_context_or_response(context_id)
    if response:
        return response
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    user = get_user_by_id(get_user_id_from_request(request))
    try:
        version = build_context_service.create_file_version(
            context,
            version=req_json.get("version") or "",
            branch=req_json.get("branch"),
            dockerfile=req_json.get("dockerfile") or context.default_dockerfile,
            files=req_json.get("files") or [],
            deletions=req_json.get("deletions") or [],
            commit_message=req_json.get("commit_message") or "",
            creator=user,
        )
    except build_context_service.BuildContextError as exc:
        return api_fail(message=str(exc))
    _write_container_audit(
        "container_image.context.files.commit",
        user,
        f"{context.name} {version.version}",
        context_id=str(context.id),
        version_id=str(version.id),
        version=version.version,
    )
    return api_success(data=build_context_service.version_to_dict(version), message="多文件版本已提交，正在物化")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def trigger_scan(request: HttpRequest, image_id: str) -> HttpResponse:
    """触发指定容器镜像的异步漏洞扫描任务。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        包含镜像 ID 与当前扫描状态的响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    from src.apps.container_image.tasks import enqueue_image_scan
    enqueue_image_scan(str(image.id))
    user = get_user_by_id(get_user_id_from_request(request))
    _write_container_audit(
        "container_image.scan.trigger",
        user,
        f"{image.repository}:{image.tag}",
        image_id=str(image.id),
        repository=image.repository,
        tag=image.tag,
    )
    return api_success(data={
        "image_id": str(image.id),
        "scan_status": image.scan_status or "pending",
    }, message="漏洞扫描已触发")


@api_permission(PERM_MANAGE_CONTAINER_IMAGE)
def get_scan_results(request: HttpRequest, image_id: str) -> HttpResponse:
    """获取指定容器镜像的漏洞扫描汇总结果。

    Args:
        request: HTTP 请求对象。
        image_id: 目标镜像 ID。

    Returns:
        漏洞扫描汇总数据响应。
    """
    image, response = _get_image_or_response(image_id)
    if response:
        return response
    default_audit_publisher.write_access_log(get_user_id_from_request(request), request, "容器镜像管理", f"查看镜像漏洞扫描结果: {image.repository}:{image.tag}")
    return api_success(data={
        "image_id": str(image.id),
        "scan_status": image.scan_status,
        "scan_timestamp": image.scan_timestamp,
        "total_vulnerabilities": image.total_vulnerabilities,
        "critical_count": image.critical_count,
        "high_count": image.high_count,
        "medium_count": image.medium_count,
        "low_count": image.low_count,
    })
