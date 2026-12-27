"""节点系统操作 API：重启/关机操作提交、操作详情与节点系统操作摘要端点。"""

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.services.system_operations import (
    NodeSystemOperationError,
    NodeSystemOperationService,
    SubmitSystemOperation,
    operation_to_dict,
)
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_REBOOT_NODE, PERM_SHUTDOWN_NODE
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def submit_system_operation(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """提交节点重启或关机操作。

    Args:
        request: 请求对象（携带 operation、idempotency_key 与 reason）。
        node_uuid: 目标节点 UUID（关键字参数）。

    Returns:
        统一响应；受理返回 202，未登录、节点不存在或权限不足返回失败响应。
    """
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    data = request.validated_data
    operation_kind = data["operation"]
    required_permission = PERM_REBOOT_NODE if operation_kind == "reboot" else PERM_SHUTDOWN_NODE
    from src.apps.core.authz.resource import default_resource_authz_service
    from src.apps.node_manager.models import Node

    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return api_fail(message="节点不存在", code="NODE_NOT_FOUND", http_status=404)
    if not default_resource_authz_service.can_node(user, node.uuid, required_permission):
        return api_fail(message="没有执行该节点系统操作的权限", code="PERMISSION_DENIED", http_status=403)
    try:
        operation = NodeSystemOperationService.submit(
            SubmitSystemOperation(
                node_uuid=str(node.uuid),
                operation=operation_kind,
                idempotency_key=data["idempotency_key"],
                reason=data.get("reason", ""),
            ),
            actor=user,
        )
    except NodeSystemOperationError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
    return api_success(data=operation_to_dict(operation), http_status=202)


def get_system_operation(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """读取单个节点系统操作的详情。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID（关键字参数）。
        operation_id: 系统操作 ID（关键字参数）。

    Returns:
        统一响应；未登录、操作不存在或权限不足返回失败响应。
    """
    from src.apps.node_manager.models import NodeSystemOperation
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    operation = NodeSystemOperation.objects.select_related("node").filter(
        operation_id=operation_id, node_id=node_uuid,
    ).first()
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    if operation is None:
        return api_fail(message="节点系统操作不存在", code="SYSTEM_OPERATION_NOT_FOUND", http_status=404)
    if not is_node_available_for_user(user, operation.node):
        return api_fail(message="当前无权限操作该节点", code="PERMISSION_DENIED", http_status=403)
    required_permission = PERM_REBOOT_NODE if operation.operation == "reboot" else PERM_SHUTDOWN_NODE
    if not is_node_available_for_user(user, operation.node, permission_code=required_permission):
        return api_fail(message="没有查看该节点系统操作的权限", code="PERMISSION_DENIED", http_status=403)
    return api_success(data=operation_to_dict(operation))


def get_system_operation_summary(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """读取节点系统操作摘要：在线状态、运行任务数、活动操作与能力开关。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID（关键字参数）。

    Returns:
        统一响应；未登录、节点不存在或权限不足返回失败响应。
    """
    from src.apps.group.group_task.models import Group_Task_Audit
    from src.apps.node_manager.models import Node, Node_BaseInfo, NodeSystemOperation
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    node = Node.objects.filter(uuid=node_uuid).first()
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    if node is None:
        return api_fail(message="节点不存在", code="NODE_NOT_FOUND", http_status=404)
    if not is_node_available_for_user(user, node):
        return api_fail(message="当前无权限操作该节点", code="PERMISSION_DENIED", http_status=403)
    if not (
        is_node_available_for_user(user, node, permission_code=PERM_REBOOT_NODE)
        or is_node_available_for_user(user, node, permission_code=PERM_SHUTDOWN_NODE)
    ):
        return api_fail(message="没有查看节点系统操作的权限", code="PERMISSION_DENIED", http_status=403)
    base_info = Node_BaseInfo.objects.filter(node=node).first()
    active_operation = NodeSystemOperation.objects.filter(
        node=node,
        status__in=NodeSystemOperation.ACTIVE_STATUSES,
    ).order_by("submitted_at").first()
    try:
        plugin_running_task_count = NodeSystemOperationService.plugin_active_workloads(node_uuid=str(node.uuid))
    except NodeSystemOperationError:
        plugin_running_task_count = None
    return api_success(data={
        "node_uuid": str(node.uuid),
        "online": bool(base_info and base_info.online),
        "running_task_count": Group_Task_Audit.objects.filter(
            node=node, status__in=("running", "starting", "stopping", "recovering"), end_time__isnull=True,
        ).count(),
        "plugin_running_task_count": plugin_running_task_count,
        "system_operation_enabled": bool(
            "node:system_operation" in {str(item) for item in (node.capabilities or [])}
            and (node.safe_flags or {}).get("system_operation", False)
        ),
        "active_operation_id": str(active_operation.operation_id) if active_operation else "",
        "active_operation_status": str(active_operation.status) if active_operation else "",
    })
