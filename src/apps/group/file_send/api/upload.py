"""集群文件分发的上传接口：预签名授权与完成确认。"""
from django.http import HttpRequest, HttpResponse
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.permissions import PERM_CLUSTER_FILE_SEND
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.response_serializers import api_success, api_fail, i18n_text
from src.util.messages import MSG_FILE_HASH_INVALID, MSG_FILE_NAME_TOO_LONG, MSG_FILE_NOT_UPLOADED, MSG_FILE_SIZE_INVALID, MSG_JSON_PARSE_FAILED, MSG_S3_HASH_CHECK_FAILED, MSG_S3_SAVE_FAILED, MSG_S3_SIZE_CHECK_FAILED, MSG_S3_UPLOAD_AUTH_FAILED, MSG_PARAMS_INCOMPLETE
from src.util.s3Utils import file_exists_in_s3, get_presigned_put_url, get_s3_object_info
from src.util.s3Utils import calculate_s3_object_sha256, copy_s3_object, delete_file_from_s3
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request
from src.apps.group.file_send.constants import is_valid_sha256_hex
UPLOAD_URL_EXPIRES = 15 * 60
MAX_FILE_NAME_LENGTH = 255
TEMP_OBJECT_PREFIX = "tmp/uploads/"
def _temp_object_name(file_hash: str) -> str:
    """生成临时上传对象的存储键名。"""
    return f"{TEMP_OBJECT_PREFIX}{file_hash}"
def _validate_sha256(file_hash: str) -> bool:
    """校验字符串是否为合法的 SHA-256 十六进制哈希。"""
    return is_valid_sha256_hex(file_hash)
def _load_upload_json(req: HttpRequest):
    """读取请求体中已通过序列化器校验的数据；失败返回 None。"""
    try:
        return req.validated_data
    except Exception as e:
        Log.error(e)
        return None
@api_permission(PERM_CLUSTER_FILE_SEND)
def presign_upload(req: HttpRequest) -> HttpResponse:
    """为浏览器直传S3存储签发短时上传URL。"""
    req_json = _load_upload_json(req)
    if req_json is None:
        return api_fail(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    file_name = req_json["file_name"]
    file_hash = req_json["hash"] or req_json.get("file_hash")
    file_size = req_json["size"] or req_json.get("file_size")
    if not file_name or not file_hash:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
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
    exists = file_exists_in_s3(file_hash)
    object_name = file_hash if exists else _temp_object_name(file_hash)
    upload_url = None if exists else get_presigned_put_url(object_name, UPLOAD_URL_EXPIRES)
    if not exists and not upload_url:
        return api_fail(message=i18n_text(MSG_S3_UPLOAD_AUTH_FAILED, fallback="S3存储上传授权生成失败"))
    return api_success(data={
        "file_name": file_name,
        "hash": file_hash,
        "object_name": object_name,
        "upload_url": upload_url,
        "exists": exists,
        "expires": UPLOAD_URL_EXPIRES,
    })
@api_permission(PERM_CLUSTER_FILE_SEND)
def complete_upload(req: HttpRequest) -> HttpResponse:
    """确认浏览器直传结果，只把S3存储中真实存在的对象纳入文件分发。"""
    req_json = _load_upload_json(req)
    if req_json is None:
        return api_fail(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))
    file_name = req_json["file_name"]
    file_hash = req_json["hash"] or req_json.get("file_hash")
    file_size = req_json["size"] or req_json.get("file_size")
    if not file_name or not file_hash:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if len(file_name) > MAX_FILE_NAME_LENGTH:
        return api_fail(message=i18n_text(MSG_FILE_NAME_TOO_LONG, fallback="文件名过长"))
    if not _validate_sha256(file_hash):
        return api_fail(message=i18n_text(MSG_FILE_HASH_INVALID, fallback="文件哈希格式不正确"))
    created_final_object = False
    object_info = get_s3_object_info(file_hash)
    if object_info is None:
        temp_object_name = _temp_object_name(file_hash)
        object_info = get_s3_object_info(temp_object_name)
        if object_info is None:
            return api_fail(message=i18n_text(MSG_FILE_NOT_UPLOADED, fallback="文件尚未上传到S3存储"))
        if file_size is not None:
            try:
                expected_size = int(file_size)
            except (TypeError, ValueError):
                return api_fail(message=i18n_text(MSG_FILE_SIZE_INVALID, fallback="文件大小格式不正确"))
            if expected_size >= 0 and object_info.size != expected_size:
                delete_file_from_s3(temp_object_name)
                return api_fail(message=i18n_text(MSG_S3_SIZE_CHECK_FAILED, fallback="S3存储文件大小校验失败"))
        actual_hash = calculate_s3_object_sha256(temp_object_name)
        if actual_hash != file_hash:
            delete_file_from_s3(temp_object_name)
            return api_fail(message=i18n_text(MSG_S3_HASH_CHECK_FAILED, fallback="S3存储文件哈希校验失败"))
        if not copy_s3_object(temp_object_name, file_hash):
            return api_fail(message=i18n_text(MSG_S3_SAVE_FAILED, fallback="S3存储文件保存失败"))
        delete_file_from_s3(temp_object_name)
        created_final_object = True
        object_info = get_s3_object_info(file_hash)
    if object_info is None:
        return api_fail(message=i18n_text(MSG_FILE_NOT_UPLOADED, fallback="文件尚未上传到S3存储"))
    if file_size is not None:
        try:
            file_size = int(file_size)
        except (TypeError, ValueError):
            return api_fail(message=i18n_text(MSG_FILE_SIZE_INVALID, fallback="文件大小格式不正确"))
        if file_size >= 0 and object_info.size != file_size:
            if created_final_object:
                delete_file_from_s3(file_hash)
            return api_fail(message=i18n_text(MSG_S3_SIZE_CHECK_FAILED, fallback="S3存储文件大小校验失败"))
    user = get_user_by_id(get_user_id_from_request(req))
    default_audit_publisher.write_audit(user, "上传文件", "集群文件分发", f"{file_name} (hash256: {file_hash})")
    return api_success(data={
        "file_name": file_name,
        "hash": file_hash,
        "size": object_info.size,
    })
