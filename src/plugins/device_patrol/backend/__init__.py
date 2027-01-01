"""设备巡检插件后端。

职责边界：

- 巡检记录、图片与关联关系的持久化走插件私有数据仓储（``ctx.data``）；
- 图片先经预签名 URL 直传对象存储的临时前缀，校验大小与 SHA-256 后再提升到
  正式前缀，避免经 Panel 中转大文件；
- 过期未完成的临时上传由 manifest 声明的周期任务投递给 Worker 清理；
- 页面与仪表盘卡片以插件前端组件形式声明，权限按路由分别绑定。
"""
import hashlib
import math
import re
import time
from collections.abc import Mapping
from datetime import datetime, timezone

from src.plugin_sdk import CreateRecord, DataFilter, DataQuery, DataSort, Plugin, PluginQuotaError, RecordKey, RelationPath, UpdateRecord
from src.plugin_sdk.logger import Log
from src.plugin_sdk.request import RequestLoadJson, RequestLoadQuery
from src.plugin_sdk.response import api_error, api_fail, api_success, i18n_text
from src.plugin_sdk.messages import MSG_JSON_PARSE_FAILED, MSG_PARAMS_INCOMPLETE, MSG_PERMISSION_DENIED, MSG_REQUEST_INVALID
from src.plugin_sdk.runtime import get_context
from src.plugin_sdk.time import ensure_aware_datetime


PATROL_VIEW_PERMISSION = "plugin.device_patrol.view"
PATROL_EDIT_PERMISSION = "plugin.device_patrol.edit"
_SHA256_RE = re.compile(r"^[a-fA-F0-9]{64}$")
TEMP_UPLOAD_PREFIX = "tmp/uploads/"
TEMP_UPLOAD_TTL_SECONDS = 24 * 60 * 60
TEMP_UPLOAD_CLEANUP_TASK_TYPE = "device_patrol.cleanup_temp_uploads"
DEFAULT_TEMP_UPLOAD_CLEANUP_LIMIT = 100
MAX_TEMP_UPLOAD_CLEANUP_LIMIT = 500
MAX_TEMP_UPLOAD_CLEANUP_SCAN = 1_000
#: 单对象上传上限（与 plugin.yaml 的 storage.max_object_bytes 对齐）；
#: 前端未上报文件大小时用它签发预签名，避免宿主兜底成 1 字节。
MAX_UPLOAD_OBJECT_BYTES = 26214400
plugin = Plugin("device_patrol")


@plugin.lifecycle("load")
def on_load(_ctx):
    """注册临时上传清理的 Worker 处理器。

    Args:
        _ctx: 插件宿主上下文。
    """
    _ctx.workers.register_handler(
        TEMP_UPLOAD_CLEANUP_TASK_TYPE,
        cleanup_stale_device_patrol_temp_uploads_worker,
    )
    Log.info("设备巡检插件已加载")


def _storage_metadata_value(metadata, name, default=None):
    """读取 SDK ObjectStorage 返回的固定元数据字段。"""

    if isinstance(metadata, Mapping):
        return metadata.get(name, default)
    if name == "key":
        return metadata.key
    if name == "last_modified":
        return metadata.last_modified
    return default


def _relative_object_storage_key(key: object) -> str:
    """兼容宿主端口返回物理 key，转换为插件 API 可删除的相对 key。"""

    normalized = str(key or "").strip().lstrip("/")
    physical_prefix = "plugin/device_patrol/"
    if normalized.startswith(physical_prefix):
        return normalized[len(physical_prefix):]
    return normalized


def _cleanup_limit(payload: object) -> int:
    """校验清理任务的载荷并返回本轮删除上限。

    Args:
        payload: 任务载荷，只允许 ``limit`` 字段。

    Returns:
        本轮最多删除的对象数。

    Raises:
        ValueError: 载荷不是对象、含未知字段，或 ``limit`` 不是 1 到上限之间的整数。
    """
    if not isinstance(payload, Mapping):
        raise ValueError("cleanup_temp_uploads payload 必须是对象")
    unknown = set(payload) - {"limit"}
    if unknown:
        raise ValueError(
            "cleanup_temp_uploads payload 包含未知字段: "
            + ", ".join(sorted(unknown))
        )
    limit = payload.get("limit", DEFAULT_TEMP_UPLOAD_CLEANUP_LIMIT)
    if type(limit) is not int or not 1 <= limit <= MAX_TEMP_UPLOAD_CLEANUP_LIMIT:
        raise ValueError(
            "cleanup_temp_uploads limit 必须是 1 到 "
            f"{MAX_TEMP_UPLOAD_CLEANUP_LIMIT} 之间的整数"
        )
    return limit


def cleanup_stale_device_patrol_temp_uploads(
    ctx,
    payload: object,
    *,
    now_epoch: int | None = None,
) -> dict[str, int]:
    """清理本插件对象命名空间中过期但未完成的图片上传。"""

    limit = _cleanup_limit(payload)
    cutoff = int(time.time() if now_epoch is None else now_epoch) - TEMP_UPLOAD_TTL_SECONDS
    scanned = deleted = recent_skipped = invalid_timestamp_skipped = 0
    scan_limited = False
    page = ctx.object_storage.list_page(TEMP_UPLOAD_PREFIX, limit=MAX_TEMP_UPLOAD_CLEANUP_SCAN)
    scan_limited = page["next_cursor"] is not None
    for metadata in page["items"]:
        key = _relative_object_storage_key(_storage_metadata_value(metadata, "key"))
        if not key.startswith(TEMP_UPLOAD_PREFIX):
            # 即使宿主适配器异常返回越界条目，也绝不删除它。
            continue
        scanned += 1
        last_modified = _storage_metadata_value(metadata, "last_modified")
        if type(last_modified) not in {int, float} or not math.isfinite(last_modified) or last_modified <= 0:
            invalid_timestamp_skipped += 1
            continue
        if last_modified >= cutoff:
            recent_skipped += 1
            continue
        if deleted >= limit:
            scan_limited = True
            break
        # 失败应进入 Worker 的受控重试，不能静默吞掉而留下无限期对象。
        ctx.object_storage.delete(key)
        deleted += 1
    return {
        "scanned": scanned,
        "deleted": deleted,
        "recent_skipped": recent_skipped,
        "invalid_timestamp_skipped": invalid_timestamp_skipped,
        "scan_limited": int(scan_limited),
    }


def cleanup_stale_device_patrol_temp_uploads_worker(payload: object) -> dict[str, int]:
    """Worker 入口：在插件沙箱与 SDK 上下文中执行临时上传清理。

    Args:
        payload: 任务载荷，语义同 ``cleanup_stale_device_patrol_temp_uploads``。

    Returns:
        含扫描、删除、跳过计数的统计字典。
    """
    return cleanup_stale_device_patrol_temp_uploads(get_context(), payload)


@plugin.route("records", methods=["GET", "POST"], required_permission=PATROL_VIEW_PERMISSION)
def api_records(ctx, request, **_kwargs):
    """巡检记录列表与创建。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求；GET 走分页查询，POST 创建记录并建立图片关联。

    Returns:
        统一响应信封：GET 返回分页数据与统计，POST 返回创建结果。
    """
    records = ctx.data.repository("Record")
    if request.method == "GET":
        query = RequestLoadQuery(request)
        page = _positive_int(query.get("page", 1), default=1)
        page_size = min(_positive_int(query.get("pageSize", 20), default=20), 100)
        ordering = (DataSort("time", "desc"), DataSort("id", "desc"))
        try:
            result = records.list(DataQuery(
                ordering=ordering, page=page, page_size=page_size,
                include=(RelationPath("record_images.image"),),
            ))
        except PluginQuotaError:
            result = records.list(DataQuery(ordering=ordering, page=page, page_size=page_size))
        passed = records.list(DataQuery(filters=(DataFilter("status", "eq", "通过"),), page_size=1)).total
        users = _summaries(ctx, tuple(_field(record, "user_id") for record in result.records))
        return api_success(data={
            "totalCount": result.total, "passCount": passed, "pendingCount": max(result.total - passed, 0),
            "maxPage": max(1, (result.total + page_size - 1) // page_size), "currentPage": page,
            "list": [_record_to_dict(ctx, record, users) for record in result.records],
        })

    try:
        data = RequestLoadJson(request)
    except Exception as exc:
        return _json_error(exc)
    actor = _actor(ctx)
    if actor is None:
        return _identity_error()
    content, status, title = data.get("content"), data.get("status"), data.get("title")
    image_hashes = tuple(str(item.get("hash") if isinstance(item, dict) else item or "").strip() for item in (data.get("images") or ()))
    if content is None or status is None or title is None or any(not _valid_hash(item) for item in image_hashes):
        return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    storage = ctx.object_storage
    existing_hashes = tuple(item for item in image_hashes if storage.head(f"images/{item}"))
    request_key = _request_idempotency_key(request, "record", actor["id"], content, status, title, existing_hashes)
    with ctx.data.transaction() as transaction:
        record_repository = transaction.repository("Record")
        image_repository = transaction.repository("Image")
        relation_repository = transaction.repository("RecordImage")
        record = record_repository.create(
            CreateRecord({"user_id": actor["id"], "content": str(content), "status": str(status), "title": str(title)}),
            idempotency_key=request_key,
        )
        for position, image_hash in enumerate(existing_hashes):
            image = _find_or_create_image(image_repository, image_hash)
            relation_repository.create(
                CreateRecord({"record_id": record.key.id, "image_id": image.key.id, "position": position}),
                idempotency_key=f"relation:{record.key.id}:{image.key.id}",
            )
    return api_success(data="")


@plugin.route("records/<int:record_id>", methods=["GET", "PUT", "DELETE"], required_permission=PATROL_VIEW_PERMISSION)
def api_record_detail(ctx, request, record_id, **_kwargs):
    """单条巡检记录的查询、更新与删除。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求；删除仅允许记录归属本人。
        record_id: 记录主键。

    Returns:
        统一响应信封；记录不存在返回 404，删除越权返回权限不足。
    """
    records = ctx.data.repository("Record")
    record = records.get(key=RecordKey(int(record_id)))
    if record is None:
        return api_error(message=i18n_text("api.plugin.device_patrol.notFound", fallback="记录不存在"), http_status=404)
    if request.method == "GET":
        return api_success(data=_record_to_dict(ctx, record, _summaries(ctx, (_field(record, "user_id"),))))
    if request.method == "PUT":
        try:
            data = RequestLoadJson(request)
        except Exception as exc:
            return _json_error(exc)
        if any(data.get(name) is None for name in ("content", "status", "title")):
            return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
        records.update(record.key, UpdateRecord({"content": str(data["content"]), "status": str(data["status"]), "title": str(data["title"])}))
        return api_success(message=i18n_text("api.plugin.device_patrol.updated", fallback="更新成功"))

    actor = _actor(ctx)
    if actor is None or actor["id"] != _field(record, "user_id"):
        return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback="权限不足"), code="PERMISSION_DENIED")
    image_hashes = [item["hash"] for item in _images_for_record(ctx, record)]
    with ctx.data.transaction() as transaction:
        relation_repository = transaction.repository("RecordImage")
        related = relation_repository.list(DataQuery(filters=(DataFilter("record_id", "eq", record.key.id),), page_size=100))
        for relation in related.records:
            relation_repository.delete(relation.key)
        transaction.repository("Record").delete(record.key)
    _cleanup_unlinked_images(ctx, image_hashes)
    return api_success(message=i18n_text("api.plugin.device_patrol.deleted", fallback="删除成功"))


@plugin.route("images/<str:image_hash>", methods=["GET"], required_permission=PATROL_VIEW_PERMISSION)
def api_image(ctx, _request, image_hash, **_kwargs):
    """签发已上传巡检图片的只读预签名 URL。

    Args:
        ctx: 插件宿主上下文。
        _request: HTTP 请求，本视图未使用。
        image_hash: 图片的 SHA-256 哈希。

    Returns:
        统一响应信封：含预签名 URL 与哈希；哈希非法或对象不存在返回 404。
    """
    image_hash = str(image_hash or "")
    if not _valid_hash(image_hash) or not ctx.object_storage.head(f"images/{image_hash}"):
        return api_error(message=i18n_text("api.plugin.device_patrol.imageNotFound", fallback="图片不存在"), http_status=404)
    url = ctx.object_storage.presigned_get(f"images/{image_hash}")
    if not url:
        return api_fail(message=i18n_text("api.plugin.device_patrol.presignFailed", fallback="图片URL生成失败"))
    return api_success(data={"url": url, "hash": image_hash})


@plugin.route("upload/presign", methods=["POST"], required_permission=PATROL_VIEW_PERMISSION)
def api_upload_presign(ctx, request, **_kwargs):
    """为图片直传签发临时前缀的 PUT 预签名 URL；已存在同哈希对象时直接复用。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，载荷含文件名、SHA-256 哈希、大小与 MIME 类型。

    Returns:
        统一响应信封：含预签名 URL、必需请求头与有效期；参数非法或签发失败
        时返回对应错误。
    """
    try:
        data = RequestLoadJson(request)
    except Exception as exc:
        return _json_error(exc)
    file_name, file_hash, file_size = data.get("file_name"), str(data.get("hash") or ""), data.get("size")
    if not file_name or not _valid_hash(file_hash):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    try:
        size = None if file_size is None else int(file_size)
        if size is not None and size < 0:
            raise ValueError
    except (TypeError, ValueError):
        return api_fail(message=i18n_text("api.plugin.device_patrol.sizeInvalid", fallback="文件大小格式不正确"))
    storage = ctx.object_storage
    if storage.head(f"images/{file_hash}"):
        return api_success(data={"exists": True, "hash": file_hash})
    # 预签名 URL 的 content_type 必须与浏览器 PUT 实际携带的一致（宿主按
    # manifest 白名单精确匹配）；"image/*" 不是合法 MIME，且 size 缺省时
    # 宿主会把 max_size_bytes 兜底成 1 字节，二者都会让上传失败。
    content_type = str(data.get("content_type") or "application/octet-stream").split(";", 1)[0].strip().lower()
    presign_size = size if size is not None else MAX_UPLOAD_OBJECT_BYTES
    result = storage.presigned_put(
        f"tmp/uploads/{file_hash}",
        content_type=content_type,
        max_size_bytes=presign_size,
    )
    url = _result_value(result, "url")
    if not url:
        return api_fail(message=i18n_text("api.plugin.device_patrol.uploadAuthFailed", fallback="S3存储上传授权生成失败"))
    return api_success(data={
        "exists": False, "hash": file_hash, "upload_url": url,
        "headers": dict(_result_value(result, "headers", {}) or {}),
        "object_key": _result_value(result, "object_key", f"tmp/uploads/{file_hash}"),
        "expires_at": _result_value(result, "expires_at"), "max_size_bytes": _result_value(result, "max_size_bytes"),
        "content_type": _result_value(result, "content_type"),
    })


@plugin.route("upload/complete", methods=["POST"], required_permission=PATROL_VIEW_PERMISSION)
def api_upload_complete(ctx, request, **_kwargs):
    """校验临时对象的大小与 SHA-256，通过后提升为正式对象并记审计。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，载荷含文件名、SHA-256 哈希与大小。

    Returns:
        统一响应信封；文件尚未上传、大小或哈希校验失败、保存失败时返回对应
        错误，并已删除被判定为篡改的临时对象。
    """
    try:
        data = RequestLoadJson(request)
    except Exception as exc:
        return _json_error(exc)
    file_name, file_hash, file_size = data.get("file_name"), str(data.get("hash") or ""), data.get("size")
    if not file_name or not _valid_hash(file_hash):
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    storage, final_key, temp_key = ctx.object_storage, f"images/{file_hash}", f"tmp/uploads/{file_hash}"
    if storage.head(final_key):
        _audit_upload(ctx, file_name, file_hash)
        return api_success(data={"hash": file_hash, "file_name": file_name})
    temp_info = storage.head(temp_key)
    if not temp_info:
        return api_fail(message=i18n_text("api.plugin.device_patrol.notUploaded", fallback="文件尚未上传到S3存储"))
    try:
        expected_size = None if file_size is None else int(file_size)
    except (TypeError, ValueError):
        return api_fail(message=i18n_text("api.plugin.device_patrol.sizeInvalid", fallback="文件大小格式不正确"))
    if expected_size is not None and expected_size >= 0 and _result_value(temp_info, "size_bytes") != expected_size:
        storage.delete(temp_key)
        return api_fail(message=i18n_text("api.plugin.device_patrol.sizeCheckFailed", fallback="S3存储文件大小校验失败"))
    if storage.sha256(temp_key) != file_hash:
        storage.delete(temp_key)
        return api_fail(message=i18n_text("api.plugin.device_patrol.hashCheckFailed", fallback="S3存储文件哈希校验失败"))
    try:
        storage.compose(final_key, [temp_key], content_type=_result_value(temp_info, "content_type", "image/jpeg") or "image/jpeg")
    except Exception:
        return api_fail(message=i18n_text("api.plugin.device_patrol.saveFailed", fallback="S3存储文件保存失败"))
    storage.delete(temp_key)
    _audit_upload(ctx, file_name, file_hash)
    return api_success(data={"hash": file_hash, "file_name": file_name})


@plugin.route("records/<int:record_id>/images/reorder", methods=["POST"], required_permission=PATROL_EDIT_PERMISSION)
def api_reorder_images(ctx, request, record_id, **_kwargs):
    """按提交的顺序重写记录内图片的排序位置。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，载荷含 ``order`` 数组。
        record_id: 记录主键。

    Returns:
        统一响应信封；记录不存在返回 404，缺少 ``order`` 返回参数不完整。
    """
    record = ctx.data.repository("Record").get(key=RecordKey(int(record_id)))
    if record is None:
        return api_error(message=i18n_text("api.plugin.device_patrol.notFound", fallback="记录不存在"), http_status=404)
    try:
        order_list = RequestLoadJson(request).get("order") or ()
    except Exception as exc:
        return _json_error(exc)
    if not order_list:
        return api_fail(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    relation_repository = ctx.data.repository("RecordImage")
    for position, item in enumerate(order_list):
        image_hash = str(item.get("hash") if isinstance(item, dict) else item or "")
        image = _find_image(ctx, image_hash)
        if image is None:
            continue
        links = relation_repository.list(DataQuery(filters=(DataFilter("record_id", "eq", record.key.id), DataFilter("image_id", "eq", image.key.id)), page_size=1))
        if links.records:
            relation_repository.update(links.records[0].key, UpdateRecord({"position": position}))
    return api_success(message=i18n_text("api.plugin.device_patrol.reordered", fallback="排序已更新"))


@plugin.route("records/<int:record_id>/images", methods=["PUT"], required_permission=PATROL_EDIT_PERMISSION)
def api_edit_images(ctx, request, record_id, **_kwargs):
    """增量增删记录关联的图片，并清理因此失去关联的图片对象。

    Args:
        ctx: 插件宿主上下文。
        request: HTTP 请求，载荷含 ``add`` 与 ``remove`` 哈希数组。
        record_id: 记录主键。

    Returns:
        统一响应信封；记录不存在返回 404，哈希格式非法返回参数错误。
    """
    record = ctx.data.repository("Record").get(key=RecordKey(int(record_id)))
    if record is None:
        return api_error(message=i18n_text("api.plugin.device_patrol.notFound", fallback="记录不存在"), http_status=404)
    try:
        data = RequestLoadJson(request)
    except Exception as exc:
        return _json_error(exc)
    add_hashes = tuple(str(item or "") for item in (data.get("add") or ()))
    remove_hashes = tuple(str(item or "") for item in (data.get("remove") or ()))
    if any(not _valid_hash(item) for item in (*add_hashes, *remove_hashes)):
        return api_fail(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数错误"))
    storage = ctx.object_storage
    existing = _images_for_record(ctx, record)
    next_position = max((int(item["position"]) for item in existing), default=-1) + 1
    available_add_hashes = tuple(image_hash for image_hash in add_hashes if storage.head(f"images/{image_hash}"))
    with ctx.data.transaction() as transaction:
        images = transaction.repository("Image")
        relations = transaction.repository("RecordImage")
        for offset, image_hash in enumerate(available_add_hashes):
            image = _find_or_create_image(images, image_hash)
            relations.create(CreateRecord({"record_id": record.key.id, "image_id": image.key.id, "position": next_position + offset}), idempotency_key=f"relation:{record.key.id}:{image.key.id}")
        for image_hash in remove_hashes:
            image = _find_image_with(images, image_hash)
            if image is None:
                continue
            links = relations.list(DataQuery(filters=(DataFilter("record_id", "eq", record.key.id), DataFilter("image_id", "eq", image.key.id)), page_size=1))
            for link in links.records:
                relations.delete(link.key)
    _cleanup_unlinked_images(ctx, remove_hashes)
    return api_success(message=i18n_text("api.plugin.device_patrol.imagesUpdated", fallback="图片已更新"))


@plugin.audit_action("上传图片", module="巡检记录", description="上传巡检记录图片")
def audit_upload_image():
    """声明「上传图片」审计项；实际写入由 ``_audit_upload`` 完成。"""
    return None


@plugin.frontend_component("page", name="PatrolPage", entry="PatrolPage.vue", route="/plugins/device_patrol/page", menu_title="设备巡检", menu_title_key="plugin.device_patrol.menu.title", menu_section="operations", menu_icon="mdi-shield-check-outline", menu_order=50, required_permission=PATROL_VIEW_PERMISSION, frontend_dependencies=["viewerjs"], styles=["PatrolPage.extra.css"], props={"apiBase": "/api/plugins/device_patrol"})
def patrol_page():
    """注册设备巡检页面及其菜单入口。"""
    return None


@plugin.frontend_component(
    "dashboard",
    name="PatrolDashboardWidget",
    entry="PatrolDashboardWidget.vue",
    title="设备巡检",
    icon="mdi-shield-check-outline",
    required_permission=PATROL_VIEW_PERMISSION,
    dashboard={
        "description": "汇总设备巡检通过率、待处理项与最新巡检记录动态",
        "color": "primary",
        "default_size": "medium",
        "min_size": "small",
        "allowed_sizes": ["small", "medium", "large", "wide"],
        "defaultW": 6,
        "defaultH": 4,
        "minW": 4,
        "minH": 3,
        "maxW": 12,
        "maxH": 8,
        "order": 50,
    },
    props={"apiBase": "/api/plugins/device_patrol"},
)
def patrol_dashboard():
    """注册设备巡检仪表盘卡片。"""
    return None


def _images_for_record(ctx, record):
    """读取记录关联的图片列表，优先复用记录上已展开的反向关系。

    Args:
        ctx: 插件宿主上下文。
        record: 巡检记录。

    Returns:
        含哈希与排序位置的字典列表；关系缺失时为空列表。
    """
    links = record.relations.get("record_images")
    if links is None:
        links = ctx.data.repository("Record").related(
            record.key, relation="record_images",
            query=DataQuery(
                ordering=(DataSort("position"), DataSort("id")), page_size=100,
                include=(RelationPath("image"),),
            ),
        )
    if links is None:
        return []
    return [
        {"hash": _field(link.relations["image"], "image_hash"), "position": _field(link, "position")}
        for link in links.records if link.relations["image"] is not None
    ]


def _record_to_dict(ctx, record, users=None):
    """把巡检记录仓储记录转换为接口响应字典。

    Args:
        ctx: 插件宿主上下文。
        record: 巡检记录。
        users: 预取的用户摘要映射；缺省时按记录归属单独查询。

    Returns:
        接口响应字典。
    """
    if users is None:
        users = _summaries(ctx, (_field(record, "user_id"),))
    user = users.get(_field(record, "user_id"), {})
    return {"id": record.key.id, "user": user.get("realName") or user.get("userName"), "content": _field(record, "content"), "status": _field(record, "status"), "title": _field(record, "title"), "time": _format_datetime(_field(record, "time")), "images": _images_for_record(ctx, record)}


def _find_image(ctx, image_hash):
    """按哈希在图片仓储中查找记录。

    Args:
        ctx: 插件宿主上下文。
        image_hash: 图片 SHA-256 哈希。

    Returns:
        图片记录；哈希非法或不存在时返回 None。
    """
    return _find_image_with(ctx.data.repository("Image"), image_hash)


def _find_image_with(repository, image_hash):
    """在指定图片仓储中按哈希查找记录。

    Args:
        repository: 图片仓储。
        image_hash: 图片 SHA-256 哈希。

    Returns:
        图片记录；哈希非法或不存在时返回 None。
    """
    if not _valid_hash(image_hash):
        return None
    page = repository.list(DataQuery(filters=(DataFilter("image_hash", "eq", image_hash),), page_size=1))
    return page.records[0] if page.records else None


def _find_or_create_image(repository, image_hash):
    """按哈希查找图片记录，不存在时以幂等键创建。

    Args:
        repository: 图片仓储。
        image_hash: 图片 SHA-256 哈希。

    Returns:
        已存在或新建的图片记录。
    """
    return _find_image_with(repository, image_hash) or repository.create(CreateRecord({"image_hash": image_hash}), idempotency_key=f"image:{image_hash}")


def _cleanup_unlinked_images(ctx, image_hashes):
    """删除已无任何记录关联的图片记录与对象；对象删除失败仅告警。

    Args:
        ctx: 插件宿主上下文。
        image_hashes: 待检查的图片哈希序列。
    """
    images, relations = ctx.data.repository("Image"), ctx.data.repository("RecordImage")
    for image_hash in image_hashes:
        image = _find_image_with(images, image_hash)
        if image is None:
            continue
        links = relations.list(DataQuery(filters=(DataFilter("image_id", "eq", image.key.id),), page_size=1))
        if links.records:
            continue
        images.delete(image.key)
        try:
            ctx.object_storage.delete(f"images/{image_hash}")
        except Exception as exc:
            Log.warning(f"清理未关联巡检图片失败 image={image_hash}: {exc}")


def _actor(ctx):
    """读取当前最终用户身份；不可用时返回 None。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        含主键、用户名与真实姓名的字典；不可用时为 None。
    """
    try:
        user = ctx.users.get_current_profile()
        return {"id": int(user.user_id), "userName": user.username, "realName": user.real_name}
    except Exception:
        return None


def _summaries(ctx, user_ids):
    """批量读取用户摘要；查询失败时返回空映射。

    Args:
        ctx: 插件宿主上下文。
        user_ids: 待查询的用户主键序列。

    Returns:
        用户主键到摘要字典的映射。
    """
    ids = tuple(sorted({int(user_id) for user_id in user_ids if user_id not in (None, "")}))
    if not ids:
        return {}
    try:
        response = ctx.users.get_summaries(user_ids=ids)
    except Exception:
        return {}
    return {item.user_id: {"userName": item.username, "realName": item.real_name, "avatar": item.avatar} for item in response.users}


def _audit_upload(ctx, file_name, file_hash):
    """写入「上传图片」审计记录；身份不可用时跳过。

    Args:
        ctx: 插件宿主上下文。
        file_name: 原始文件名，超长时截断。
        file_hash: 图片 SHA-256 哈希。
    """
    actor = _actor(ctx)
    if actor:
        ctx.audit.write(actor["id"], "上传图片", "巡检记录", f"{str(file_name)[:200]} (sha256: {file_hash})")


def _request_idempotency_key(request, *parts):
    """优先使用请求头显式幂等键，否则由载荷摘要导出。

    Args:
        request: HTTP 请求。
        *parts: 参与摘要计算的载荷片段。

    Returns:
        幂等键字符串（显式键最长 128 字符）。
    """
    headers = request.headers or {}
    supplied = str(headers.get("Idempotency-Key") or headers.get("idempotency-key") or "").strip()
    if supplied:
        return supplied[:128]
    payload = "|".join(str(item) for item in parts)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _valid_hash(value):
    """判断值是否为合法的 64 位十六进制 SHA-256 哈希。

    Args:
        value: 待校验的值。

    Returns:
        合法返回 True，否则 False。
    """
    return bool(_SHA256_RE.fullmatch(str(value or "")))


def _field(record, name):
    """读取仓储记录字段。

    Args:
        record: 仓储记录。
        name: 字段名。

    Returns:
        字段值；不存在时为 None。
    """
    return record.fields.get(name)


def _format_datetime(value):
    """把仓储返回的时间统一为 UTC ISO 字符串。

    Args:
        value: 原始时间值（``datetime`` 或 ISO 文本）。

    Returns:
        UTC ISO 字符串；值为 None 时返回 None，无法解析时原样返回文本。
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        try:
            parsed = datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        except ValueError:
            return str(value)
    return ensure_aware_datetime(parsed).astimezone(timezone.utc).isoformat()


def _result_value(value, name, default=None):
    """从对象存储端口响应中读取指定字段。

    Args:
        value: 端口响应，必须是映射。
        name: 字段名。
        default: 字段缺失时的回落值。

    Returns:
        字段值。

    Raises:
        ValueError: 端口响应不是映射。
    """
    if isinstance(value, Mapping):
        return value.get(name, default)
    raise ValueError("对象存储端口响应必须是对象")


def _positive_int(value, *, default):
    """把查询参数解析为正整数，非法或非正时回落到默认值。

    Args:
        value: 原始参数值。
        default: 回落值。

    Returns:
        解析后的正整数。
    """
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    return parsed if parsed > 0 else default


def _json_error(exc):
    """把 JSON 解析失败转换为统一错误响应。

    Args:
        exc: 解析过程中抛出的异常。

    Returns:
        含解析失败信息的错误响应。
    """
    Log.error(exc)
    return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback=f"JSON解析失败:{exc}", detail=str(exc)))


def _identity_error():
    """当前用户身份不可用时返回统一错误。"""
    return api_fail(message=i18n_text(MSG_PERMISSION_DENIED, fallback="当前用户身份不可用"), code="PERMISSION_DENIED")
