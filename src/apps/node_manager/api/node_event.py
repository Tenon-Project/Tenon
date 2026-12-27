"""节点事件 API：节点事件列表分页查询与事件详情端点。"""

from django.http import HttpRequest

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.node_manager.utils.nodeUtil import (
    get_node_by_uuid,
    is_node_available_for_user,
    node_uuid_exists,
)
from src.apps.node_manager.utils.nodeEventUtil import getNodeEvents, event_id_exists, get_event_by_id, filterEventList
from src.apps.node_manager.models import Node_Event
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import (
    MSG_NODE_EVENT_NOT_FOUND,
    MSG_NODE_NOT_FOUND,
    MSG_NODE_PERMISSION_DENIED,
    MSG_PARAMS_INCOMPLETE,
    MSG_REQUEST_INVALID,
)

from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, get_page_content, get_max_page, parse_positive_int
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request


def get_node_events(req: HttpRequest, node_uuid=None):
    """获取节点事件列表"""
    if node_uuid:
        import json
        try:
            params = req.validated_query_params or req.query_params
            page = parse_positive_int(params.get("page"), 1)
            pageSize = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
            dateRange_raw = params.get("dateRange", "")
            try:
                dateRange = json.loads(dateRange_raw) if dateRange_raw else None
            except (json.JSONDecodeError, TypeError):
                dateRange = None
            level_raw = params.get("level", "[]")
            try:
                level = json.loads(level_raw) if level_raw else []
            except (json.JSONDecodeError, TypeError):
                level = []
            status_raw = params.get("status", "")
            status = None if not status_raw else status_raw.lower() == "true"
            search = params.get("search", "")
        except Exception as e:
            Log.error(f"节点事件查询参数解析失败: {e}")
            return api_error(message=i18n_text(MSG_REQUEST_INVALID, fallback="参数解析失败"))
    else:
        req_json = req.validated_data
        node_uuid = req_json.get('node_uuid', '')
        page = req_json.get("page", 1)
        pageSize = req_json.get("pageSize", 20)
        dateRange = req_json.get("dateRange")
        level = req_json.get("level")
        status = req_json.get("status")
        search = req_json.get("search", "")
    if not node_uuid:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not node_uuid_exists(node_uuid):
        return api_fail(message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"), http_status=404)
    user = get_user_by_id(get_user_id_from_request(req))
    node = get_node_by_uuid(node_uuid)
    if not user or not is_node_available_for_user(user, node):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点"),
            code="PERMISSION_DENIED",
            http_status=403,
        )
    items: list = []
    result = getNodeEvents(node_uuid).order_by('-id')
    result = filterEventList(result, search, dateRange, level, status)
    pageQuery = get_page_content(result, page, pageSize)
    if pageQuery:
        for item in pageQuery:
            items.append({
                'event_id': item.get('id'),
                'type': item.get('type'),
                'desc': item.get('description'),
                'level': item['display_level'],
                'update_time': item.get('update_time'),
                'closed': True if item.get('end_time') else False,
            })
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "节点事件", f"获取节点列表(页码: {page} 页大小: {pageSize})")
    return api_success(data={
        "maxPage": get_max_page(result.all().count(), pageSize),
        "currentPage": page,
        "list": items
    })


def get_event_info(req: HttpRequest, event_id=None):
    """获取节点事件信息"""
    if event_id is None:
        req_json = req.validated_data
        event_id = req_json['event_id']
    if not event_id:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not event_id_exists(event_id):
        return api_fail(message=i18n_text(MSG_NODE_EVENT_NOT_FOUND, fallback="事件ID不存在"), http_status=404)
    event: Node_Event = get_event_by_id(event_id)
    user = get_user_by_id(get_user_id_from_request(req))
    if not user or not is_node_available_for_user(user, event.node):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点"),
            code="PERMISSION_DENIED",
            http_status=403,
        )
    default_audit_publisher.write_access_log(get_user_id_from_request(req), req, "节点事件", f"根据id获取节点事件信息：{event.id}")
    return api_success(data={
        "start_time": event.start_time,
        "update_time": event.update_time,
        "end_time": event.end_time,
        'phase': [{'title': i.title, 'desc': i.description, 'timestamp': i.timestamp} for i in event.phase.all()]
    })
