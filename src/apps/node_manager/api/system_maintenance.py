"""节点系统维护 API：系统资料读取、维护预检、维护操作提交/确认/取消端点。"""

from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node, NodeMaintenanceOperation, NodeSystemProfile
from src.apps.node_manager.services.system_maintenance import MaintenanceError, NodeMaintenanceService, operation_to_dict
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import (
    PERM_EXECUTE_NODE_SYSTEM_MAINTENANCE,
    PERM_MANAGE_NODE_SYSTEM_MAINTENANCE,
    PERM_VIEW_NODE_SYSTEM_MAINTENANCE,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _actor(request: HttpRequest):
    """从请求解析当前登录用户；未登录时抛出 MaintenanceError。"""
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        raise MaintenanceError("TOKEN_MISSING", "账户未登录", 403)
    return user


def _node_for_user(user, node_uuid: str, permission_code: str = PERM_VIEW_NODE_SYSTEM_MAINTENANCE) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise MaintenanceError("NODE_NOT_FOUND", "节点不存在", 404)
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise MaintenanceError("PERMISSION_DENIED", "当前无权限访问该节点", 403)
    return node


def _permission_for_operation(operation: str) -> str:
    """返回维护操作对应的动作权限码。"""
    permission = PERM_VIEW_NODE_SYSTEM_MAINTENANCE
    if operation not in {"check_system_updates", "check_package_updates", "list_installed_packages", "search_packages", "get_package_info", "get_reboot_required"}:
        permission = PERM_EXECUTE_NODE_SYSTEM_MAINTENANCE
    if operation in {"remove_packages", "autoremove_packages", "install_system_updates", "upgrade_all_packages", "repair_package_manager", "release_upgrade"}:
        permission = PERM_MANAGE_NODE_SYSTEM_MAINTENANCE
    return permission


def _require_operation(user, node: Node, operation: str) -> None:
    """按目标节点的实际动作权限裁决维护操作。"""
    if not is_node_available_for_user(user, node, permission_code=_permission_for_operation(operation)):
        raise MaintenanceError("PERMISSION_DENIED", "没有执行该节点维护操作的权限", 403)


def profile(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """读取节点系统资料；节点尚未上报资料时返回 unrecognized 占位。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID（关键字参数）。

    Returns:
        统一响应；data 为系统资料或未识别占位。
    """
    try:
        user = _actor(request)
        node = _node_for_user(user, node_uuid)
        item = NodeSystemProfile.objects.filter(node=node).first()
        if item is None:
            return api_success(data={"support_state": "unrecognized", "capabilities": [], "message": "节点尚未上报系统资料"})
        from src.apps.node_manager.services.system_maintenance import profile_data_for_node
        return api_success(data=profile_data_for_node(node, item))
    except MaintenanceError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def preflight(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """对请求的维护操作执行预检。

    Args:
        request: 请求对象（携带已校验的维护请求数据）。
        node_uuid: 目标节点 UUID（关键字参数）。

    Returns:
        统一响应；data 为预检结果。
    """
    try:
        user = _actor(request)
        node = _node_for_user(user, node_uuid)
        command = NodeMaintenanceService.validate_request(request.validated_data)
        _require_operation(user, node, command.operation)
        return api_success(data=NodeMaintenanceService.preflight(node, command))
    except MaintenanceError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def operations(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """GET 列出节点最近 100 条维护操作；POST 创建维护操作。

    Args:
        request: 请求对象（POST 携带已校验的维护请求数据）。
        node_uuid: 目标节点 UUID（关键字参数）。

    Returns:
        统一响应；POST 受理返回 202，需要确认的操作附带确认令牌。
    """
    try:
        user = _actor(request)
        node = _node_for_user(user, node_uuid)
        if request.method.lower() == "get":
            rows = NodeMaintenanceOperation.objects.filter(node=node).select_related("node").order_by("-submitted_at")[:100]
            return api_success(data=[operation_to_dict(row) for row in rows])
        command = NodeMaintenanceService.validate_request(request.validated_data)
        _require_operation(user, node, command.operation)
        operation, token = NodeMaintenanceService.create(node=node, actor=user, command=command)
        payload = operation_to_dict(operation)
        if token:
            payload["confirmation_token"] = token
        return api_success(data=payload, http_status=202)
    except MaintenanceError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def operation_detail(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """读取单个维护操作的详情与日志。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID（关键字参数）。
        operation_id: 维护操作 ID（关键字参数）。

    Returns:
        统一响应；操作不存在时返回 OPERATION_NOT_FOUND。
    """
    try:
        user = _actor(request)
        node = _node_for_user(user, node_uuid)
        operation = NodeMaintenanceOperation.objects.select_related("node").filter(operation_id=operation_id, node=node).first()
        if operation is None:
            raise MaintenanceError("OPERATION_NOT_FOUND", "维护任务不存在", 404)
        return api_success(data=operation_to_dict(operation, include_logs=True))
    except MaintenanceError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def confirm(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """确认待确认的维护操作并继续执行。

    Args:
        request: 请求对象（携带 confirmation_token）。
        node_uuid: 目标节点 UUID（关键字参数）。
        operation_id: 维护操作 ID（关键字参数）。

    Returns:
        统一响应；返回 202 与最新操作状态。
    """
    try:
        user = _actor(request)
        node = _node_for_user(user, node_uuid, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        operation = NodeMaintenanceService.confirm(operation_id, request.validated_data["confirmation_token"], user, node=node)
        return api_success(data=operation_to_dict(operation), http_status=202)
    except MaintenanceError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def cancel(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """取消维护操作。

    Args:
        request: 请求对象。
        node_uuid: 目标节点 UUID（关键字参数）。
        operation_id: 维护操作 ID（关键字参数）。

    Returns:
        统一响应；返回 202 与最新操作状态。
    """
    try:
        user = _actor(request)
        node = _node_for_user(user, node_uuid, PERM_EXECUTE_NODE_SYSTEM_MAINTENANCE)
        operation = NodeMaintenanceService.cancel(operation_id, user, node=node)
        return api_success(data=operation_to_dict(operation), http_status=202)
    except MaintenanceError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
