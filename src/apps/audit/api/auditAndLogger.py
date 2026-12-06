from typing import Iterable

import csv
import io

from django.core.cache import cache
from django.core.exceptions import ObjectDoesNotExist
from django.db.models import Q, QuerySet
from django.http import StreamingHttpResponse
from django.utils.timezone import localtime

from src.apps.audit.i18n import localize_session_action, localize_value
from src.apps.audit.models import Audit, Access_Log, FileChange_Log, System_Log, User_Session_Log, Node_Session_Log
from src.apps.audit.services.redactor import redact, redact_payload
from src.apps.core.audit.publisher import AuditPublisher
from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.auth.service import is_super_admin_user
from src.util.permissions import PERM_VIEW_AUDIT
from src.util.api_i18n import get_request_locale
from src.util.cache_keys import CACHE_PREFIX_AUDIT_EXPORT_RATE_LIMIT, CACHE_TTL_AUDIT_EXPORT_RATE_LIMIT
from src.util.pageUtils import get_max_page
from src.util.response_serializers import api_success, api_error
from src.util.logger import Log
from src.util.datetime_utils import parse_datetime_as_aware
from src.util.Request import RequestLoadQuery


def _query_value(req, *keys, default=None):
    source = RequestLoadQuery(req)
    for key in keys:
        value = source.get(key)
        if value not in (None, ""):
            return value
    return default


def _to_int(value, default=1) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_int_list(value) -> list[int] | None:
    if value in (None, ""):
        return None
    if isinstance(value, str):
        values = value.split(",")
    elif isinstance(value, Iterable):
        values = list(value)
    else:
        values = [value]

    result = []
    for item in values:
        try:
            result.append(int(item))
        except (TypeError, ValueError):
            continue
    return result or None


def _parse_date_range(req):
    start = _query_value(req, "date_range[start]", "date[start]")
    end = _query_value(req, "date_range[end]", "date[end]")
    if start or end:
        return {"start": start, "end": end}
    return None


def _apply_date_range(result: QuerySet, date_range: dict | None):
    if not date_range:
        return result

    start_date = parse_datetime_as_aware(date_range.get("start")) if date_range.get("start") else None
    end_date = parse_datetime_as_aware(date_range.get("end")) if date_range.get("end") else None

    if start_date and end_date:
        return result.filter(time__range=(start_date, end_date))
    if start_date:
        return result.filter(time__gte=start_date)
    if end_date:
        return result.filter(time__lte=end_date)
    return result


def _apply_search_filter(result: QuerySet, model, search: str | None):
    if not search:
        return result
    if model is Audit:
        return result.filter(
            Q(content__icontains=search) |
            Q(module__icontains=search) |
            Q(action__icontains=search) |
            Q(user__userName__icontains=search) |
            Q(ip__icontains=search) |
            Q(request_id__icontains=search)
        )
    if model is Access_Log:
        return result.filter(
            Q(ip__icontains=search) |
            Q(user__userName__icontains=search) |
            Q(content__icontains=search) |
            Q(module__icontains=search) |
            Q(request_id__icontains=search)
        )
    if model is FileChange_Log:
        return result.filter(
            Q(user__userName__icontains=search) |
            Q(filepath__icontains=search) |
            Q(action__icontains=search) |
            Q(request_id__icontains=search)
        )
    if model is System_Log:
        return result.filter(
            Q(module__icontains=search) |
            Q(content__icontains=search) |
            Q(request_id__icontains=search)
        )
    if model is User_Session_Log:
        return result.filter(
            Q(ip__icontains=search) |
            Q(user__userName__icontains=search) |
            Q(request_id__icontains=search)
        )
    if model is Node_Session_Log:
        return result.filter(
            Q(ip__icontains=search) |
            Q(node__name__icontains=search) |
            Q(request_id__icontains=search)
        )
    return result


def _apply_user_filter(result: QuerySet, model, user: str | None):
    user_value = str(user).strip() if user not in (None, "") else ""
    if not user_value:
        return result
    if user_value.isdigit():
        return result.filter(user_id=int(user_value))
    if model in (Audit, Access_Log, FileChange_Log, User_Session_Log):
        return result.filter(user__userName__icontains=user_value)
    return result


def _apply_audit_registry_filters(
        result: QuerySet,
        model,
        *,
        module_id: str | None,
        category: str | None,
        severity: str | None,
):
    if model is not Audit:
        return result
    module_id_value = str(module_id).strip() if module_id not in (None, "") else ""
    if module_id_value:
        result = result.filter(module_id=module_id_value)
    category_value = str(category).strip() if category not in (None, "") else ""
    if category_value:
        result = result.filter(category=category_value)
    severity_value = str(severity).strip() if severity not in (None, "") else ""
    if severity_value:
        result = result.filter(severity=severity_value)
    return result


def _apply_node_filter(result: QuerySet, model, node: str | None):
    node_value = str(node).strip() if node not in (None, "") else ""
    if not node_value:
        return result
    if model is Audit:
        return result.filter(
            Q(node_snapshot__uuid__icontains=node_value) |
            Q(node_snapshot__name__icontains=node_value)
        )
    if model is Node_Session_Log:
        return result.filter(
            Q(node__uuid__icontains=node_value) |
            Q(node__name__icontains=node_value) |
            Q(node_snapshot__uuid__icontains=node_value) |
            Q(node_snapshot__name__icontains=node_value)
        )
    return result


def _apply_action_filter(result: QuerySet, model, action: int | str | None):
    if action is None:
        return result
    if model in (Audit, FileChange_Log):
        return result.filter(action__icontains=action)
    if model in (User_Session_Log, Node_Session_Log):
        return result.filter(action=action)
    return result


def _filter_result(
        result: QuerySet,
        model,
        date_range: dict | None = None,
        search: str | None = None,
        user: str | None = None,
        module: str | None = None,
        module_id: str | None = None,
        category: str | None = None,
        severity: str | None = None,
        node: str | None = None,
        level: list[int] | None = None,
        action: int | str | None = None,
        action_id: str | None = None,
        node_id: str | None = None,
        resource_type: str | None = None,
        target_id: str | None = None,
):
    result = _apply_date_range(result, date_range)
    result = _apply_search_filter(result, model, search)
    result = _apply_user_filter(result, model, user)

    module_value = str(module).strip() if module not in (None, "") else ""
    if module_value and model in (Audit, Access_Log, System_Log):
        result = result.filter(module__icontains=module_value)

    result = _apply_audit_registry_filters(
        result,
        model,
        module_id=module_id,
        category=category,
        severity=severity,
    )
    result = _apply_node_filter(result, model, node)

    if level is not None and model is System_Log:
        result = result.filter(level__in=level)

    result = _apply_action_filter(result, model, action)

    if action_id is not None and model is Audit:
        result = result.filter(action_id=str(action_id).strip())

    if node_id is not None and model is Audit:
        result = result.filter(node_snapshot__uuid__icontains=node_id)

    if resource_type is not None and model is Audit:
        result = result.filter(module__icontains=resource_type)

    target_value = str(target_id).strip() if target_id not in (None, "") else ""
    if target_value and model is Audit:
        result = result.filter(
            Q(extension__target_id=target_value) |
            Q(extension__isnull=True, content__icontains=target_value)
        )

    return result


def _page_params(req) -> tuple[int, int]:
    page = max(_to_int(_query_value(req, "page", default=1), 1), 1)
    page_size = max(_to_int(_query_value(req, "pageSize", default=20), 20), 1)
    return page, page_size


def _paginate(queryset: QuerySet, page: int, page_size: int) -> tuple[list, int, int]:
    count = queryset.count()
    max_page = get_max_page(count, page_size)
    current_page = min(page, max_page) if max_page else 1
    start = page_size * (current_page - 1)
    end = start + page_size
    return list(queryset[start:end]), max_page, current_page


def _i18n(value, key, params, locale, field):
    text, payload = localize_value(value, key, params, locale, field)
    return text, payload


def _serialize_audit(item: Audit, locale: str, *, redact_content: bool = True):
    action, action_i18n = _i18n(item.action, item.action_key, item.action_params, locale, "action")
    module, module_i18n = _i18n(item.module, item.module_key, item.module_params, locale, "module")
    content, content_i18n = _i18n(item.content, item.content_key, item.content_params, locale, "content")
    if redact_content:
        content = redact(content)
    username = item.user.userName if item.user_id and item.user else None
    try:
        extension = item.extension
    except ObjectDoesNotExist:
        extension = None
    raw_payload = extension.payload if extension else {}
    payload = redact_payload(raw_payload) if isinstance(raw_payload, (dict, list)) else raw_payload
    schema_id = extension.schema_id if extension else ""
    schema_version = extension.schema_version if extension else 0
    target_type = extension.target_type if extension else ""
    target_id = extension.target_id if extension else ""
    related_node_uuid = extension.related_node_uuid if extension else ""
    related_user_id = extension.related_user_id if extension else None
    return {
        "id": item.id,
        "user": username,
        "userId": item.user_id,
        "userName": username,
        "time": item.time,
        "action": action,
        "operation": action,
        "module": module,
        "moduleId": item.module_id,
        "actionId": item.action_id,
        "category": item.category,
        "severity": item.severity,
        "content": content,
        "detail": content,
        "ip": item.ip,
        "userAgent": item.user_agent,
        "requestId": item.request_id,
        "payload": payload,
        "payloadSchemaId": schema_id,
        "payloadSchemaVersion": schema_version,
        "targetType": target_type,
        "targetId": target_id,
        "relatedNodeUuid": related_node_uuid,
        "relatedUserId": related_user_id,
        "actionI18n": action_i18n,
        "moduleI18n": module_i18n,
        "contentI18n": content_i18n,
    }


def _serialize_access(item: Access_Log, locale: str, *, redact_content: bool = True):
    module, module_i18n = _i18n(item.module, item.module_key, item.module_params, locale, "module")
    content, content_i18n = _i18n(item.content, item.content_key, item.content_params, locale, "content")
    if redact_content:
        content = redact(content)
    username = item.user.userName if item.user_id and item.user else None
    return {
        "id": item.id,
        "user": username,
        "userId": item.user_id,
        "userName": username,
        "time": item.time,
        "ip": item.ip,
        "module": module,
        "content": content,
        "detail": content,
        "userAgent": item.user_agent,
        "requestId": item.request_id,
        "moduleI18n": module_i18n,
        "contentI18n": content_i18n,
    }


def _serialize_file_change(item: FileChange_Log, locale: str):
    action, action_i18n = _i18n(item.action, item.action_key, item.action_params, locale, "action")
    username = item.user.userName if item.user_id and item.user else None
    return {
        "id": item.id,
        "user": username,
        "userId": item.user_id,
        "userName": username,
        "time": item.time,
        "action": action,
        "path": item.filepath,
        "filepath": item.filepath,
        "ip": item.ip,
        "userAgent": item.user_agent,
        "requestId": item.request_id,
        "actionI18n": action_i18n,
    }


def _serialize_system(item: System_Log, locale: str, *, redact_content: bool = True):
    module, module_i18n = _i18n(item.module, item.module_key, item.module_params, locale, "module")
    content, content_i18n = _i18n(item.content, item.content_key, item.content_params, locale, "content")
    if redact_content:
        content = redact(content)
    return {
        "id": item.id,
        "time": item.time,
        "level": item.level,
        "module": module,
        "content": content,
        "detail": content,
        "requestId": item.request_id,
        "moduleI18n": module_i18n,
        "contentI18n": content_i18n,
    }


def _serialize_user_session(item: User_Session_Log, locale: str):
    username = item.user.userName if item.user_id and item.user else None
    action_text, action_i18n = localize_session_action(item.action, locale, node=False)
    return {
        "id": item.id,
        "user": username,
        "userId": item.user_id,
        "userName": username,
        "ip": item.ip,
        "action": item.action,
        "actionText": action_text,
        "time": item.time,
        "userAgent": item.user_agent,
        "requestId": item.request_id,
        "actionI18n": action_i18n,
    }


def _serialize_node_session(item: Node_Session_Log, locale: str):
    action_text, action_i18n = localize_session_action(item.action, locale, node=True)
    node_name = item.node.name if item.node_id and item.node else None
    return {
        "id": item.id,
        "name": node_name,
        "nodeName": node_name,
        "nodeUuid": str(item.node_id) if item.node_id else None,
        "ip": item.ip,
        "action": item.action,
        "actionText": action_text,
        "time": item.time,
        "userAgent": item.user_agent,
        "requestId": item.request_id,
        "actionI18n": action_i18n,
    }


def _page_response(req, queryset, model, serializer, *, level=None, action=None,
                   user=None, module=None, module_id=None, category=None, severity=None,
                   node=None, node_id=None, resource_type=None, target_id=None, action_id=None):
    page, page_size = _page_params(req)
    locale = get_request_locale(req)
    result = _filter_result(
        queryset.order_by("-time"),
        model,
        date_range=_parse_date_range(req),
        search=_query_value(req, "search"),
        user=user,
        module=module,
        module_id=module_id,
        category=category,
        severity=severity,
        node=node,
        level=level,
        action=action,
        action_id=action_id,
        node_id=node_id,
        resource_type=resource_type,
        target_id=target_id,
    )
    items, max_page, current_page = _paginate(result, page, page_size)
    return api_success(data={
        "maxPage": max_page,
        "currentPage": current_page,
        "list": [serializer(item, locale) for item in items],
    })


@api_permission(PERM_VIEW_AUDIT)
def getAudit(req):
    return _page_response(
        req,
        Audit.objects.select_related("user").select_related("extension"),
        Audit,
        _serialize_audit,
        user=_query_value(req, "user"),
        module=_query_value(req, "module", "resource_type"),
        module_id=_query_value(req, "moduleId", "module_id"),
        category=_query_value(req, "category"),
        severity=_query_value(req, "severity"),
        node=_query_value(req, "node"),
        action=_query_value(req, "action"),
        action_id=_query_value(req, "actionId", "action_id"),
        node_id=_query_value(req, "node_id"),
        resource_type=_query_value(req, "resource_type"),
        target_id=_query_value(req, "target_id"),
    )


@api_permission(PERM_VIEW_AUDIT)
def getAccessLog(req):
    return _page_response(
        req,
        Access_Log.objects.select_related("user"),
        Access_Log,
        _serialize_access,
        user=_query_value(req, "user"),
        module=_query_value(req, "module"),
    )


@api_permission(PERM_VIEW_AUDIT)
def getFileChangeLog(req):
    return _page_response(
        req,
        FileChange_Log.objects.select_related("user"),
        FileChange_Log,
        _serialize_file_change,
        user=_query_value(req, "user"),
        action=_query_value(req, "action"),
    )


@api_permission(PERM_VIEW_AUDIT)
def getSystemLog(req):
    return _page_response(
        req,
        System_Log.objects.all(),
        System_Log,
        _serialize_system,
        module=_query_value(req, "module"),
        level=_parse_int_list(_query_value(req, "level")),
    )


@api_permission(PERM_VIEW_AUDIT)
def get_user_session_log(req):
    action = _query_value(req, "action")
    return _page_response(
        req,
        User_Session_Log.objects.select_related("user"),
        User_Session_Log,
        _serialize_user_session,
        user=_query_value(req, "user"),
        action=_to_int(action, None) if action not in (None, "") else None,
    )


@api_permission(PERM_VIEW_AUDIT)
def get_node_session_log(req):
    action = _query_value(req, "action")
    return _page_response(
        req,
        Node_Session_Log.objects.select_related("node"),
        Node_Session_Log,
        _serialize_node_session,
        node=_query_value(req, "node"),
        action=_to_int(action, None) if action not in (None, "") else None,
    )


AUDIT_EXPORT_MAX_ROWS = 100000
AUDIT_EXPORT_RATE_LIMIT = 5

CSV_HEADERS = ("timestamp", "level", "action", "module", "operator", "target", "content")

_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _csv_escape(value: str) -> str:
    if value and value[0] in _FORMULA_PREFIXES:
        return "\t" + value
    return value


def _is_admin_user(req) -> bool:
    user_id = _request_user_id(req)
    if not user_id:
        return False
    try:
        return is_super_admin_user(user_id)
    except Exception:
        return False


def _request_user_id(req) -> int | None:
    user_id = req.user_id
    if user_id is None:
        auth = req.jwt_payload
        if auth:
            user_id = auth.user_id
    if not user_id:
        return None
    try:
        return int(user_id)
    except (TypeError, ValueError):
        return None


def _request_rate_identity(req) -> str:
    user_id = _request_user_id(req)
    if user_id is not None:
        return f"user:{user_id}"
    meta = req.META or {}
    ip = str(meta.get("HTTP_X_FORWARDED_FOR") or meta.get("REMOTE_ADDR") or "anonymous").split(",")[0].strip()
    return f"ip:{ip or 'anonymous'}"


def _audit_export_rate_limited(req) -> bool:
    key = f"{CACHE_PREFIX_AUDIT_EXPORT_RATE_LIMIT}{_request_rate_identity(req)}"
    if cache.add(key, 1, timeout=CACHE_TTL_AUDIT_EXPORT_RATE_LIMIT):
        return False
    try:
        count = cache.incr(key)
    except ValueError:
        cache.set(key, 1, timeout=CACHE_TTL_AUDIT_EXPORT_RATE_LIMIT)
        return False
    return count > AUDIT_EXPORT_RATE_LIMIT


def _write_unredacted_export_audit(req, *, row_count: int) -> None:
    user_id = _request_user_id(req)
    if user_id is None:
        return
    try:
        AuditPublisher.write(
            action_id="audit.export.unredacted",
            actor=user_id,
            request=req,
            payload={
                "row_count": row_count,
                "format": "csv",
                "redact": False,
            },
            content_params={"row_count": row_count},
            target_type="audit_export",
            target_id="csv",
        )
    except Exception as exc:
        Log.warning(f"记录未脱敏审计导出失败: {exc}")


def _build_export_queryset(req):
    result = _filter_result(
        Audit.objects.select_related("user").select_related("extension").order_by("-time"),
        Audit,
        date_range=_parse_date_range(req),
        search=_query_value(req, "search"),
        user=_query_value(req, "user"),
        module=_query_value(req, "module", "resource_type"),
        module_id=_query_value(req, "moduleId", "module_id"),
        category=_query_value(req, "category"),
        severity=_query_value(req, "severity"),
        node=_query_value(req, "node"),
        action=_query_value(req, "action"),
        action_id=_query_value(req, "actionId", "action_id"),
        node_id=_query_value(req, "node_id"),
        resource_type=_query_value(req, "resource_type"),
        target_id=_query_value(req, "target_id"),
    )
    return result


def _csv_row_from_audit(item: Audit, *, redact_content: bool = True) -> list[str]:
    content = item.content
    if redact_content:
        content = redact(content)
    username = item.user.userName if item.user_id and item.user else ""
    node_name = ""
    if item.node_snapshot:
        node_name = item.node_snapshot.get("name", "")
    ts = item.time
    if ts:
        if ts.tzinfo is None:
            timestamp = ts.strftime("%Y-%m-%d %H:%M:%S")
        else:
            timestamp = localtime(ts).strftime("%Y-%m-%d %H:%M:%S")
    else:
        timestamp = ""
    return [
        _csv_escape(timestamp),
        "",
        _csv_escape(item.action),
        _csv_escape(item.module),
        _csv_escape(username),
        _csv_escape(node_name),
        _csv_escape(content),
    ]


def _csv_stream(queryset, *, redact_content: bool = True):
    buf = io.StringIO()
    writer = csv.writer(buf, quoting=csv.QUOTE_ALL)
    writer.writerow(CSV_HEADERS)
    yield buf.getvalue().encode("utf-8-sig")
    buf.seek(0)
    buf.truncate(0)

    for item in queryset.iterator():
        writer.writerow(_csv_row_from_audit(item, redact_content=redact_content))
        chunk = buf.getvalue()
        buf.seek(0)
        buf.truncate(0)
        yield chunk.encode("utf-8")


@api_permission(PERM_VIEW_AUDIT)
def export_audit_csv(req):
    fmt = _query_value(req, "export_format", default="csv")
    if fmt != "csv":
        return api_error("不支持的导出格式", http_status=400)

    if _audit_export_rate_limited(req):
        return api_error("请求过于频繁，请稍后再试", code="AUDIT_EXPORT_RATE_LIMITED", http_status=429)

    queryset = _build_export_queryset(req)

    total = queryset.count()
    if total > AUDIT_EXPORT_MAX_ROWS:
        return api_error("请使用日期过滤", http_status=400)

    redact_content = True
    redact_param = _query_value(req, "redact", default="true")
    if redact_param.lower() == "false" and _is_admin_user(req):
        redact_content = False
        _write_unredacted_export_audit(req, row_count=total)

    response = StreamingHttpResponse(
        _csv_stream(queryset, redact_content=redact_content),
        content_type="text/csv; charset=utf-8-sig",
    )
    response["Content-Disposition"] = 'attachment; filename="audit_export.csv"'
    return response
