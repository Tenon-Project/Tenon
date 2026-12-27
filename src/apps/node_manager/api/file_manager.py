"""节点文件管理器的 HTTP API：S3 预签名直传、哈希校验与节点限时下载授权。"""
import re
from urllib.parse import quote
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.node_manager.models import Node
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, node_uuid_exists, is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.cache_keys import (
    CACHE_PREFIX_NODE_FILE_DOWNLOAD_AUTH,
    CACHE_TTL_NODE_FILE_DOWNLOAD_AUTH,
)
from src.util.permissions import PERM_MANAGE_NODE_FILE_UPLOAD
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_FILE_HASH_INVALID, MSG_FILE_NAME_TOO_LONG, MSG_FILE_NOT_FOUND_IN_S3, MSG_FILE_NOT_UPLOADED, MSG_FILE_SIZE_INVALID, MSG_ILLEGAL_ACCESS, MSG_JSON_PARSE_FAILED, MSG_S3_DOWNLOAD_AUTH_FAILED, MSG_S3_HASH_CHECK_FAILED, MSG_S3_SAVE_FAILED, MSG_S3_SIZE_CHECK_FAILED, MSG_S3_UPLOAD_AUTH_FAILED, MSG_NODE_NOT_FOUND, MSG_NODE_PERMISSION_DENIED, MSG_PARAMS_INCOMPLETE
from src.util.logger import Log
from src.util.s3Utils import (
    calculate_s3_object_sha256,
    copy_s3_object,
    delete_file_from_s3,
    file_exists_in_s3,
    get_s3_object_info,
    get_presigned_put_url,
    get_presigned_url,
)
from src.util.requestUtils import get_node_uuid_from_request, get_user_id_from_request, is_node_request
UPLOAD_URL_EXPIRES = 15 * 60
DOWNLOAD_URL_EXPIRES = 15 * 60
MAX_FILE_NAME_LENGTH = 255
SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
OBJECT_PREFIX = "node-file-manager/"
TEMP_OBJECT_PREFIX = f"{OBJECT_PREFIX}tmp/"
def _validate_sha256(file_hash: str) -> bool:
    """校验字符串是否为合法的 64 位十六进制 SHA-256 哈希。"""
    return bool(file_hash and SHA256_RE.match(file_hash))
def _object_name(file_hash: str) -> str:
    """返回文件哈希对应的节点文件管理正式对象名。"""
    return f"{OBJECT_PREFIX}{file_hash}"
def _temp_object_name(file_hash: str) -> str:
    """返回文件哈希对应的节点文件管理临时对象名。"""
    return f"{TEMP_OBJECT_PREFIX}{file_hash}"


def _download_auth_cache_key(node_uuid: str, file_hash: str) -> str:
    """构造节点文件下载授权的缓存键（节点与哈希均小写归一）。"""
    return f"{CACHE_PREFIX_NODE_FILE_DOWNLOAD_AUTH}{str(node_uuid).lower()}:{str(file_hash).lower()}"


def authorize_node_file_download(node_uuid: str, file_hash: str, ttl: int = CACHE_TTL_NODE_FILE_DOWNLOAD_AUTH) -> None:
    """登记目标节点对指定 file_hash 的限时下载授权。"""
    cache.set(_download_auth_cache_key(node_uuid, file_hash), True, timeout=ttl)


def is_node_file_download_authorized(node_uuid: str, file_hash: str) -> bool:
    """校验 file_hash 是否已显式授权给目标节点下载（fail-closed）。"""
    try:
        return bool(cache.get(_download_auth_cache_key(node_uuid, file_hash)))
    except Exception as exc:
        Log.error(f"节点文件下载授权校验失败: node={node_uuid} error={exc}")
        return False
def _load_json(request: HttpRequest) -> dict | None:
    """读取请求的已校验数据；解析失败时记日志并返回 None。"""
    try:
        return request.validated_data
    except Exception as e:
        Log.error(f"文件管理请求体解析失败: {e}")
        return None
def _get_user_node(request: HttpRequest, node_uuid: str, permission_code: str) -> tuple[Node | None, HttpResponse | None]:
    """解析目标节点并按指定动作权限码裁决，不使用全局权限替代。"""
    if not node_uuid or not node_uuid_exists(node_uuid):
        return None, api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"))
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id)
    node = get_node_by_uuid(node_uuid)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        return None, api_fail(message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限操作该节点"), code="PERMISSION_DENIED", http_status=403)
    return node, None
def presign_upload(request: HttpRequest, node_uuid: str) -> HttpResponse:
    """
    为节点文件管理器上传生成 S3存储 预签名 PUT URL。

    权限口径为“目标节点的 ``node.file.upload`` 动作”而非全局开关：持有该节点
    上传授予的用户才能获取直传 PUT 预签名 URL，节点级资源角色同样生效。
    """
    node, error = _get_user_node(request, node_uuid, PERM_MANAGE_NODE_FILE_UPLOAD)
    if error:
        return error
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    file_name = req_json["file_name"]
    file_hash = req_json["hash"] or req_json.get("file_hash")
    file_size = req_json["size"] or req_json.get("file_size")
    if not file_name or not file_hash:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if len(file_name) > MAX_FILE_NAME_LENGTH:
        return api_fail(message=i18n_text(MSG_FILE_NAME_TOO_LONG, fallback="文件名过长"))
    if not _validate_sha256(file_hash):
        return api_fail(message=i18n_text(MSG_FILE_HASH_INVALID, fallback="文件哈希格式不正确"))
    if file_size is not None:
        try:
            file_size = int(file_size)
        except (TypeError, ValueError):
            return api_fail(message=i18n_text(MSG_FILE_SIZE_INVALID, fallback="文件大小格式不正确"))
        if file_size < 0:
            return api_fail(message=i18n_text(MSG_FILE_SIZE_INVALID, fallback="文件大小格式不正确"))
    final_object = _object_name(file_hash)
    exists = file_exists_in_s3(final_object)
    object_name = final_object if exists else _temp_object_name(file_hash)
    upload_url = None if exists else get_presigned_put_url(object_name, UPLOAD_URL_EXPIRES)
    if not exists and not upload_url:
        return api_fail(message=i18n_text(MSG_S3_UPLOAD_AUTH_FAILED, fallback="S3存储上传授权生成失败"))
    default_audit_publisher.write_audit(
        get_user_id_from_request(request),
        "生成上传授权",
        "节点文件管理",
        f"节点: {node.name}({node.uuid}) 文件: {file_name}",
    )
    return api_success(data={
        "file_name": file_name,
        "hash": file_hash,
        "object_name": object_name,
        "upload_url": upload_url,
        "exists": exists,
        "expires": UPLOAD_URL_EXPIRES,
    })
def complete_upload(request: HttpRequest, node_uuid: str) -> HttpResponse:
    """
    确认 S3存储 直传文件，校验大小和 SHA-256 后转为节点可下载对象。

    与 presign 同一口径，按目标节点的 ``node.file.upload`` 动作裁决，避免低权
    用户绕过 presign 阶段直接完成上传。
    """
    node, error = _get_user_node(request, node_uuid, PERM_MANAGE_NODE_FILE_UPLOAD)
    if error:
        return error
    req_json = _load_json(request)
    if req_json is None:
        return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    file_name = req_json["file_name"]
    file_hash = req_json["hash"] or req_json.get("file_hash")
    file_size = req_json["size"] or req_json.get("file_size")
    if not file_name or not file_hash:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if len(file_name) > MAX_FILE_NAME_LENGTH:
        return api_fail(message=i18n_text(MSG_FILE_NAME_TOO_LONG, fallback="文件名过长"))
    if not _validate_sha256(file_hash):
        return api_fail(message=i18n_text(MSG_FILE_HASH_INVALID, fallback="文件哈希格式不正确"))
    final_object = _object_name(file_hash)
    object_info = get_s3_object_info(final_object)
    if object_info is None:
        temp_object = _temp_object_name(file_hash)
        object_info = get_s3_object_info(temp_object)
        if object_info is None:
            return api_fail(message=i18n_text(MSG_FILE_NOT_UPLOADED, fallback="文件尚未上传到S3存储"))
        expected_size = None
        if file_size is not None:
            try:
                expected_size = int(file_size)
            except (TypeError, ValueError):
                return api_fail(message=i18n_text(MSG_FILE_SIZE_INVALID, fallback="文件大小格式不正确"))
            if expected_size >= 0 and object_info.size != expected_size:
                delete_file_from_s3(temp_object)
                return api_fail(message=i18n_text(MSG_S3_SIZE_CHECK_FAILED, fallback="S3存储文件大小校验失败"))
        actual_hash = calculate_s3_object_sha256(temp_object)
        if actual_hash != file_hash:
            delete_file_from_s3(temp_object)
            return api_fail(message=i18n_text(MSG_S3_HASH_CHECK_FAILED, fallback="S3存储文件哈希校验失败"))
        if not copy_s3_object(temp_object, final_object):
            return api_fail(message=i18n_text(MSG_S3_SAVE_FAILED, fallback="S3存储文件保存失败"))
        delete_file_from_s3(temp_object)
        object_info = get_s3_object_info(final_object)
    if object_info is None:
        return api_fail(message=i18n_text(MSG_FILE_NOT_UPLOADED, fallback="文件尚未上传到S3存储"))
    if file_size is not None:
        try:
            file_size = int(file_size)
        except (TypeError, ValueError):
            return api_fail(message=i18n_text(MSG_FILE_SIZE_INVALID, fallback="文件大小格式不正确"))
        if file_size >= 0 and object_info.size != file_size:
            return api_fail(message=i18n_text(MSG_S3_SIZE_CHECK_FAILED, fallback="S3存储文件大小校验失败"))
    authorize_node_file_download(str(node.uuid), file_hash)
    download_url = f"/api/nodes/{node.uuid}/files/download/{file_hash}?file_name={quote(file_name)}"
    default_audit_publisher.write_audit(
        get_user_id_from_request(request),
        "上传文件",
        "节点文件管理",
        f"节点: {node.name}({node.uuid}) 文件: {file_name} hash256: {file_hash}",
    )
    return api_success(data={
        "file_name": file_name,
        "hash": file_hash,
        "size": object_info.size,
        "download_url": download_url,
        "expires": DOWNLOAD_URL_EXPIRES,
    })
def node_download_file(request: HttpRequest, node_uuid: str, file_hash: str) -> HttpResponse:
    """
    节点端获取文件管理器上传对象的 S3存储 短时下载 URL。
    """
    request_node_uuid = get_node_uuid_from_request(request)
    if not is_node_request(request) or not request_node_uuid:
        return api_fail(message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问：仅节点可获取下载授权"), http_status=403)
    if str(request_node_uuid) != str(node_uuid):
        return api_fail(message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问：节点不匹配"), http_status=403)
    if not Node.objects.filter(uuid=node_uuid).exists():
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"), http_status=404)
    if not _validate_sha256(file_hash):
        return api_fail(message=i18n_text(MSG_FILE_HASH_INVALID, fallback="文件哈希格式不正确"))
    if not is_node_file_download_authorized(str(node_uuid), file_hash):
        return api_fail(
            message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问：文件未授权给该节点"),
            code="FILE_DOWNLOAD_NOT_AUTHORIZED",
            http_status=403,
        )
    # 命名空间固定为节点文件管理上传对象；不再回退到裸 file_hash（集群分发
    # 命名空间），避免节点下载与 file_send 对象混用。
    object_name = _object_name(file_hash)
    if not file_exists_in_s3(object_name):
        return api_fail(message=i18n_text(MSG_FILE_NOT_FOUND_IN_S3, fallback="文件不存在于S3存储"), http_status=404)
    presigned_url = get_presigned_url(object_name, DOWNLOAD_URL_EXPIRES)
    if not presigned_url:
        return api_fail(message=i18n_text(MSG_S3_DOWNLOAD_AUTH_FAILED, fallback="S3存储下载授权生成失败"))
    # 该授权仅节点可获取，节点是独立进程：票据相对路径必须绝对化。
    from src.util.s3Utils import absolute_url
    presigned_url = absolute_url(presigned_url)
    return api_success(
        data={
            "url": presigned_url,
            "expires": DOWNLOAD_URL_EXPIRES,
            "file_name": request.query_params.get("file_name") or file_hash,
        },
        url=presigned_url
    )
