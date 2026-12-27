"""节点系统管理 API：服务与防火墙能力的查询、刷新与操作下发。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node, NodeSystemManagementOperation, NodeSystemManagementProfile
from src.apps.node_manager.services.system_management import ManagementRequest, NodeSystemManagementService, SystemManagementError, operation_to_dict
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_MANAGE_NODE_FIREWALL, PERM_MANAGE_NODE_SERVICE, PERM_VIEW_NODE_FIREWALL, PERM_VIEW_NODE_SERVICE_MANAGEMENT
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _actor(request: HttpRequest):
    """从请求解析操作用户，未登录时拒绝。

    Raises:
        SystemManagementError: 账户未登录时抛出（permission_denied）。
    """
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise SystemManagementError("permission_denied", "账户未登录", 403)
    return user


def _node(user, node_uuid: str) -> Node:
    """按 UUID 解析目标节点并校验用户可访问性。

    Raises:
        SystemManagementError: 节点不存在（node_offline）或用户无权限时抛出。
    """
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise SystemManagementError("node_offline", "节点不存在", 404)
    if not is_node_available_for_user(user, node):
        raise SystemManagementError("permission_denied", "当前无权限访问该节点", 403)
    return node


def _permission_for(domain: str, write: bool) -> str:
    """返回域与读写语义对应的动作权限码。"""
    if domain == "service":
        return PERM_MANAGE_NODE_SERVICE if write else PERM_VIEW_NODE_SERVICE_MANAGEMENT
    return PERM_MANAGE_NODE_FIREWALL if write else PERM_VIEW_NODE_FIREWALL


def _require(user, node: Node, domain: str, write: bool) -> None:
    """按目标节点的实际动作权限裁决，不使用全局权限替代。"""
    if not is_node_available_for_user(user, node, permission_code=_permission_for(domain, write)):
        raise SystemManagementError("permission_denied", "没有该节点系统管理权限", 403)


def _require_any(user, node: Node, requirements: tuple[tuple[str, bool], ...]) -> None:
    """多个域可满足其一即可（用于能力与任务列表的只读聚合）。"""
    if any(
        is_node_available_for_user(user, node, permission_code=_permission_for(domain, write))
        for domain, write in requirements
    ):
        return
    raise SystemManagementError("permission_denied", "没有该节点系统管理权限", 403)


def capabilities(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """返回节点上报的系统管理能力，并按节点安全开关裁剪可见范围。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        _require_any(user, node, (("service", False), ("firewall", False)))
        profile = NodeSystemManagementProfile.objects.filter(node=node).first()
        if profile is None:
            return api_success(data={"platform": "unknown", "reasons": ["capability_not_reported"]})
        data = dict(profile.raw)
        reasons = list(data.get("reasons") or [])
        if not bool((node.safe_flags or {}).get("system_service_management", False)):
            data["service_backend"] = ""
            data["service_operations"] = []
            reasons.append("system_service_management_disabled")
        if not bool((node.safe_flags or {}).get("system_firewall_management", False)):
            data["firewall_backend"] = ""
            data["firewall_capabilities"] = []
            reasons.append("system_firewall_management_disabled")
        data["reasons"] = list(dict.fromkeys(str(value) for value in reasons))
        return api_success(data=data)
    except SystemManagementError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def refresh(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """触发节点系统管理能力刷新（异步排队），返回 202 确认。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        _require_any(user, node, (("service", True), ("firewall", True)))
        NodeSystemManagementService.refresh_capabilities(node)
        return api_success(data={"queued": True}, http_status=202)
    except SystemManagementError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def operations(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """GET 列出节点系统管理操作；POST 按域与动作权限创建新操作。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        if request.method.lower() == "get":
            _require_any(user, node, (("service", False), ("firewall", False)))
            rows = NodeSystemManagementOperation.objects.filter(node=node).order_by("-submitted_at")[:100]
            return api_success(data=[operation_to_dict(row) for row in rows])
        data = request.validated_data
        command = ManagementRequest(data["domain"], data["operation"], data.get("resource_id", ""), tuple(data.get("service_ids", [])), data.get("rule"), data.get("preview_operation", "create"), data["idempotency_key"])
        _require(user, node, command.domain, command.operation not in {"list", "detail", "status", "preview", "logs"})
        item = NodeSystemManagementService.create(node=node, actor=user, request=command)
        return api_success(data=operation_to_dict(item), http_status=202)
    except SystemManagementError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def operation_detail(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """返回单个系统管理操作的详情，操作必须归属该节点。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        item = NodeSystemManagementOperation.objects.filter(node=node, operation_id=operation_id).first()
        if item is None:
            raise SystemManagementError("operation_failed", "系统管理任务不存在", 404)
        _require(user, node, item.domain, False)
        return api_success(data=operation_to_dict(item))
    except SystemManagementError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)


def confirm_rollback(request: HttpRequest, *, node_uuid: str, operation_id: str) -> HttpResponse:
    """凭确认令牌确认防火墙操作回滚。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid)
        item = NodeSystemManagementOperation.objects.filter(node=node, operation_id=operation_id).first()
        if item is None:
            raise SystemManagementError("operation_failed", "系统管理任务不存在", 404)
        _require(user, node, "firewall", True)
        NodeSystemManagementService.confirm_rollback(item=item, token=request.validated_data["confirmation_token"])
        return api_success(data=operation_to_dict(item), http_status=202)
    except SystemManagementError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
