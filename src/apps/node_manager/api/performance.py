"""节点性能历史查询 REST API（替代原 WS ``node_control`` 的 ``performance_record:*``）。"""
from __future__ import annotations

from datetime import timezone as datetime_timezone

from asgiref.sync import async_to_sync
from django.http import HttpRequest, HttpResponse
from django.utils import timezone

from src.apps.node_manager.services.performance_query import parse_performance_record_query
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.utils.nodeUtil import get_node_by_uuid, is_node_available_for_user, node_uuid_exists
from src.apps.tdengine.client import tdengine_client
from src.apps.tdengine.query import TDengineQuery
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.logger import Log
from src.util.messages import MSG_NODE_NOT_FOUND, MSG_NODE_PERMISSION_DENIED, MSG_NOT_LOGGED_IN
from src.util.permissions import PERM_NODE_VIEW
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text


def get_performance_records(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """查询节点性能历史记录（GET /api/nodes/<node_uuid>/performance/records）。

    Args:
        request: 请求对象（查询参数为时间范围与设备筛选）。
        node_uuid: 目标节点 UUID（关键字参数）。

    Returns:
        统一响应；data 含设备、时间范围与使用率历史。未登录、节点不存在
        或无权限返回失败响应；TDengine 查询失败时返回空列表。
    """
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        return api_error(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            code="TOKEN_MISSING",
            http_status=403,
        )

    if not node_uuid or not node_uuid_exists(node_uuid):
        return api_fail(
            message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"),
            code="NODE_NOT_FOUND",
            http_status=404,
        )

    node: Node = get_node_by_uuid(node_uuid)
    if not is_node_available_for_user(user, node, permission_code=PERM_NODE_VIEW):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点性能记录"),
            code="PERMISSION_DENIED",
            http_status=403,
        )

    raw_query = (
        request.query_params.dict()
        if hasattr(request, "query_params") and hasattr(request.query_params, "dict")
        else (request.GET.dict() if hasattr(request.GET, "dict") else dict(request.GET))
    )
    query, errors = parse_performance_record_query(raw_query)
    if errors or query is None:
        return api_fail(
            message="; ".join(errors[:3]) if errors else "性能查询参数非法",
            code="INVALID_PARAMS",
            http_status=400,
        )

    if query.start_time and query.end_time:
        start_time = query.start_time
        end_time = query.end_time
    else:
        now = timezone.now().astimezone(datetime_timezone.utc)
        start_time = (now - timezone.timedelta(days=1)).isoformat()
        end_time = now.isoformat()

    base_info = Node_BaseInfo.objects.filter(node=node).first()

    async def _fetch_records() -> list[dict]:
        """异步查询 TDengine 性能历史，并在结束时关闭当前事件循环的连接。"""
        try:
            return await TDengineQuery.query_performance_record(
                node_uuid=str(node.uuid),
                start_time=start_time,
                end_time=end_time,
                device=query.device,
                processor_count=base_info.processor_count if base_info and base_info.processor_count else 0,
                memory_total=base_info.memory_total if base_info and base_info.memory_total else 0,
            )
        finally:
            await tdengine_client.close_for_current_loop()

    try:
        records = async_to_sync(_fetch_records)()
    except Exception as exc:
        Log.error(f"查询节点性能记录失败 node={node.uuid}: {exc}")
        records = []

    return api_success(data={
        "device": query.device,
        "start_time": start_time,
        "end_time": end_time,
        "usage_data": records,
    })
