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
    """返回给定键列表中首个非空的查询参数值。

    Args:
        req: 包含查询参数的 HTTP 请求对象。
        *keys: 按优先级顺序检查的候选查询参数名。
        default: 所有键均无非空值时返回的默认值。

    Returns:
        首个非空的查询参数值，若均不存在则返回 ``default``。
    """
    source = RequestLoadQuery(req)
    for key in keys:
        value = source.get(key)
        if value not in (None, ""):
            return value
    return default


def _to_int(value, default=1) -> int:
    """将值转换为整数，转换失败时返回默认值。

    Args:
        value: 待解析为整数的原始值。
        default: 转换失败时返回的默认值。

    Returns:
        解析后的整数值，失败时返回 ``default``。
    """
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _parse_int_list(value) -> list[int] | None:
    """将逗号分隔字符串、可迭代对象或标量解析为整数列表。

    Args:
        value: 表示一个或多个整数的原始查询参数值。

    Returns:
        成功解析的整数列表；为空或无有效整数时返回 ``None``。
    """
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
    """从请求查询参数中提取开始和结束日期字符串。

    Args:
        req: 包含查询参数的 HTTP 请求对象。

    Returns:
        任一边界存在时返回含 ``start`` 和 ``end`` 键的字典，否则返回 ``None``。
    """
    start = _query_value(req, "date_range[start]", "date[start]")
    end = _query_value(req, "date_range[end]", "date[end]")
    if start or end:
        return {"start": start, "end": end}
    return None


def _apply_date_range(result: QuerySet, date_range: dict | None):
    """按可选的起止时间范围过滤查询集。

    Args:
        result: 待基于 ``time`` 字段过滤的基础查询集。
        date_range: 可选的字典，包含 ``start`` 和/或 ``end`` 时间字符串。

    Returns:
        按解析后的时区感知时间边界过滤后的查询集。
    """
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
    """按模型类型应用不区分大小写的关键词搜索过滤。

    Args:
        result: 待过滤的基础查询集。
        model: ``result`` 对应的审计日志模型类。
        search: 可选的搜索关键词字符串。

    Returns:
        在对应模型搜索字段上匹配关键词后的查询集。
    """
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
    """按数字用户 ID 或用户名子串过滤查询集。

    Args:
        result: 待过滤的基础查询集。
        model: ``result`` 对应的审计日志模型类。
        user: 可选的用户 ID 字符串或用户名搜索词。

    Returns:
        应用用户匹配条件后的查询集（若模型支持）。
    """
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
    """对操作审计查询集应用精确的注册表元数据过滤条件。

    Args:
        result: 待过滤的基础查询集。
        model: ``result`` 对应的审计日志模型类。
        module_id: 可选的已注册审计模块 ID。
        category: 可选的审计分类标识。
        severity: 可选的审计严重级别。

    Returns:
        当 ``model`` 为 ``Audit`` 时返回过滤后的查询集，否则原样返回 ``result``。
    """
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
    """按节点 UUID 或节点名称子串过滤查询集。

    Args:
        result: 待过滤的基础查询集。
        model: ``result`` 对应的审计日志模型类。
        node: 可选的节点 UUID 或名称片段。

    Returns:
        对支持节点过滤的模型返回过滤后的查询集，否则返回 ``result``。
    """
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
    """按动作子串或精确的数字动作码过滤查询集。

    Args:
        result: 待过滤的基础查询集。
        model: ``result`` 对应的审计日志模型类。
        action: 可选的动作名称子串或会话动作整数码。

    Returns:
        对支持动作过滤的模型返回过滤后的查询集。
    """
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
    """对审计日志查询集应用所有受支持的查询过滤条件。

    Args:
        result: 待过滤的基础查询集。
        model: ``result`` 对应的审计日志模型类。
        date_range: 可选的起止时间字典，含 ``start`` 和/或 ``end`` 键。
        search: 可选的全文搜索关键词。
        user: 可选的用户 ID 或用户名过滤条件。
        module: 可选的模块名子串过滤条件。
        module_id: 可选的已注册审计模块 ID 精确过滤条件。
        category: 可选的审计分类精确过滤条件。
        severity: 可选的审计严重级别精确过滤条件。
        node: 可选的节点 UUID 或名称过滤条件。
        level: 可选的系统日志数字等级列表。
        action: 可选的动作子串或会话动作整数码。
        action_id: 可选的已注册审计动作 ID 精确过滤条件。
        node_id: 可选的匹配 ``node_snapshot`` 的节点 UUID 子串。
        resource_type: 可选的资源类型/模块子串过滤条件。
        target_id: 可选的目标 ID，匹配扩展表或历史 ``content`` 字段。

    Returns:
        应用全部适用谓词后的查询集。
    """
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
    """从请求中解析正整数分页参数。

    Args:
        req: 包含 ``page`` 和 ``pageSize`` 参数的 HTTP 请求对象。

    Returns:
        二元组 ``(page, page_size)``，两者均不小于 1。
    """
    page = max(_to_int(_query_value(req, "page", default=1), 1), 1)
    page_size = max(_to_int(_query_value(req, "pageSize", default=20), 20), 1)
    return page, page_size


def _paginate(queryset: QuerySet, page: int, page_size: int) -> tuple[list, int, int]:
    """对查询集切片并计算分页元数据。

    Args:
        queryset: 已排序的待分页查询集。
        page: 请求的从 1 开始的页码。
        page_size: 每页最大记录数。

    Returns:
        三元组 ``(items, max_page, current_page)``。
    """
    count = queryset.count()
    max_page = get_max_page(count, page_size)
    current_page = min(page, max_page) if max_page else 1
    start = page_size * (current_page - 1)
    end = start + page_size
    return list(queryset[start:end]), max_page, current_page


def _i18n(value, key, params, locale, field):
    """使用 i18n 键和回退文本对审计字段值进行本地化。

    Args:
        value: 用作回退的原始存储文本。
        key: 已持久化的 i18n 目录键（如有）。
        params: 可选的翻译模板插值参数。
        locale: 目标响应语言标识。
        field: 用于推断历史键的字段类型（如 ``module`` 或 ``action``）。

    Returns:
        二元组 ``(localized_text, i18n_metadata)``。
    """
    text, payload = localize_value(value, key, params, locale, field)
    return text, payload


def _serialize_audit(item: Audit, locale: str, *, redact_content: bool = True):
    """序列化操作审计记录，执行本地化与敏感信息脱敏。

    Args:
        item: 操作审计模型 ``Audit`` 实例。
        locale: 目标响应语言标识。
        redact_content: 是否对内容中的敏感子串执行脱敏。

    Returns:
        可序列化为 JSON 的操作审计记录字典。
    """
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
    """序列化访问日志记录，执行本地化与敏感信息脱敏。

    Args:
        item: 访问日志模型 ``Access_Log`` 实例。
        locale: 目标响应语言标识。
        redact_content: 是否对内容中的敏感子串执行脱敏。

    Returns:
        可序列化为 JSON 的访问日志记录字典。
    """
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
    """序列化文件变更日志记录并附加本地化动作元数据。

    Args:
        item: 文件变更日志模型 ``FileChange_Log`` 实例。
        locale: 目标响应语言标识。

    Returns:
        可序列化为 JSON 的文件变更记录字典。
    """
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
    """序列化系统日志记录，执行本地化与敏感信息脱敏。

    Args:
        item: 系统日志模型 ``System_Log`` 实例。
        locale: 目标响应语言标识。
        redact_content: 是否对内容中的敏感子串执行脱敏。

    Returns:
        可序列化为 JSON 的系统日志记录字典。
    """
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
    """序列化用户会话日志记录并附加本地化动作文本。

    Args:
        item: 用户会话日志模型 ``User_Session_Log`` 实例。
        locale: 目标响应语言标识。

    Returns:
        可序列化为 JSON 的用户会话记录字典。
    """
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
    """序列化节点会话日志记录并附加本地化动作文本。

    Args:
        item: 节点会话日志模型 ``Node_Session_Log`` 实例。
        locale: 目标响应语言标识。

    Returns:
        可序列化为 JSON 的节点会话记录字典。
    """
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
    """过滤、分页、序列化并封装审计日志查询集响应。

    Args:
        req: 包含查询参数与语言头的 HTTP 请求对象。
        queryset: 待查询与分页的基础查询集。
        model: ``queryset`` 对应的审计日志模型类。
        serializer: 将 ``(item, locale)`` 转为响应字典的序列化函数。
        level: 可选的系统日志数字等级列表。
        action: 可选的动作子串或会话动作整数码。
        user: 可选的用户 ID 或用户名过滤条件。
        module: 可选的模块名子串过滤条件。
        module_id: 可选的已注册审计模块 ID 精确过滤条件。
        category: 可选的审计分类精确过滤条件。
        severity: 可选的审计严重级别精确过滤条件。
        node: 可选的节点 UUID 或名称过滤条件。
        node_id: 可选的匹配 ``node_snapshot`` 的节点 UUID 子串。
        resource_type: 可选的资源类型/模块子串过滤条件。
        target_id: 可选的目标 ID 过滤条件。
        action_id: 可选的已注册审计动作 ID 精确过滤条件。

    Returns:
        包含分页审计记录的标准 API 成功响应。
    """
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
    """返回分页后的操作审计记录列表。

    Args:
        req: 包含过滤与分页参数的已认证 HTTP 请求。

    Returns:
        含序列化操作审计记录的 API 响应。
    """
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
    """返回分页后的访问日志记录列表。

    Args:
        req: 包含过滤与分页参数的已认证 HTTP 请求。

    Returns:
        含序列化访问日志记录的 API 响应。
    """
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
    """返回分页后的文件变更日志记录列表。

    Args:
        req: 包含过滤与分页参数的已认证 HTTP 请求。

    Returns:
        含序列化文件变更日志记录的 API 响应。
    """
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
    """返回分页后的系统日志记录列表。

    Args:
        req: 包含过滤与分页参数的已认证 HTTP 请求。

    Returns:
        含序列化系统日志记录的 API 响应。
    """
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
    """返回分页后的用户会话日志记录列表。

    Args:
        req: 包含过滤与分页参数的已认证 HTTP 请求。

    Returns:
        含序列化用户会话日志记录的 API 响应。
    """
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
    """返回分页后的节点会话日志记录列表。

    Args:
        req: 包含过滤与分页参数的已认证 HTTP 请求。

    Returns:
        含序列化节点会话日志记录的 API 响应。
    """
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
    """对可能触发电子表格公式注入的文本前缀添加制表符转义。

    Args:
        value: 待导出为 CSV 单元格的文本。

    Returns:
        转义后的 CSV 单元格字符串。
    """
    if value and value[0] in _FORMULA_PREFIXES:
        return "\t" + value
    return value


def _is_admin_user(req) -> bool:
    """判断当前请求用户是否具备超级管理员权限。

    Args:
        req: HTTP 请求对象。

    Returns:
        若调用方为超级管理员则返回 ``True``，否则返回 ``False``。
    """
    user_id = _request_user_id(req)
    if not user_id:
        return False
    try:
        return is_super_admin_user(user_id)
    except Exception:
        return False


def _request_user_id(req) -> int | None:
    """从请求中提取已认证用户的整数 ID。

    Args:
        req: 带有 ``user_id`` 或 ``jwt_payload`` 属性的 HTTP 请求对象。

    Returns:
        若可用且有效则返回整数用户 ID，否则返回 ``None``。
    """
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
    """构建用于导出限流缓存键的调用方身份标识。

    Args:
        req: HTTP 请求对象。

    Returns:
        已认证时返回 ``user:<id>``，否则返回 ``ip:<addr>``。
    """
    user_id = _request_user_id(req)
    if user_id is not None:
        return f"user:{user_id}"
    meta = req.META or {}
    ip = str(meta.get("HTTP_X_FORWARDED_FOR") or meta.get("REMOTE_ADDR") or "anonymous").split(",")[0].strip()
    return f"ip:{ip or 'anonymous'}"


def _audit_export_rate_limited(req) -> bool:
    """递增并检查按调用方计算的审计 CSV 导出限流计数。

    Args:
        req: HTTP 请求对象。

    Returns:
        若超过 ``AUDIT_EXPORT_RATE_LIMIT`` 则返回 ``True``。
    """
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
    """当管理员导出未脱敏 CSV 时记录严重级别安全审计。

    Args:
        req: 本次导出操作对应的 HTTP 请求对象。
        row_count: 未脱敏导出的审计记录行数。
    """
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
    """构建用于 CSV 导出的有序操作审计查询集。

    Args:
        req: 包含过滤查询参数的 HTTP 请求对象。

    Returns:
        按时间倒序排列的已过滤 ``Audit`` 查询集。
    """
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
    """将 ``Audit`` 模型实例转换为已转义的 CSV 行数据。

    Args:
        item: 待导出的 ``Audit`` 模型实例。
        redact_content: 是否对 ``content`` 中的敏感子串执行脱敏。

    Returns:
        与 ``CSV_HEADERS`` 列顺序对应的转义字符串列表。
    """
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
    """以带 UTF-8 BOM 的字节流方式输出审计查询集 CSV 数据。

    Args:
        queryset: 待遍历的已过滤 ``Audit`` 查询集。
        redact_content: 是否对行内容中的敏感子串执行脱敏。

    Yields:
        编码后的 CSV 表头与数据行字节块。
    """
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
    """将过滤后的操作审计日志流式导出为可下载的 CSV 文件。

    Args:
        req: 包含导出格式与过滤参数的已认证 HTTP 请求。

    Returns:
        成功时返回包含 CSV 附件的 ``StreamingHttpResponse``，格式、限流或行数校验失败时返回 API 错误响应。
    """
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
