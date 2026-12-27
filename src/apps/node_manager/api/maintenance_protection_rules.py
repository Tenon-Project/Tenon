"""节点维护保护规则的 REST 视图；规则读写逻辑在 services 层。"""
from __future__ import annotations

from django.db.models import Q
from django.http import HttpRequest, HttpResponse

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import MaintenanceProtectionRule, Node
from src.apps.node_manager.services.maintenance_protection_rules import MaintenanceProtectionRuleService, ProtectionRuleCommand
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import (
    PERM_MANAGE_GLOBAL_MAINTENANCE_PROTECTION,
    PERM_MANAGE_NODE_SYSTEM_MAINTENANCE,
    PERM_VIEW_NODE_SYSTEM_MAINTENANCE,
)
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def _actor(request: HttpRequest):
    """解析当前请求的操作者，未登录时抛出 PermissionError。"""
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        raise PermissionError("账户未登录")
    return user


def _node(user, node_uuid: str, permission_code: str) -> Node:
    """解析目标节点并按指定动作权限码裁决。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        raise LookupError("节点不存在")
    if not is_node_available_for_user(user, node, permission_code=permission_code):
        raise PermissionError("当前无权限访问该节点")
    return node


def _data(rule: MaintenanceProtectionRule) -> dict[str, object]:
    """把保护规则模型序列化为 API 响应数据。"""
    return {
        "rule_id": rule.pk,
        "scope": rule.scope,
        "node_uuid": str(rule.node_id or ""),
        "resource_type": rule.resource_type,
        "selector": rule.selector,
        "enabled": rule.enabled,
        "created_at": rule.created_at,
    }


def _command(data: dict[str, object]) -> ProtectionRuleCommand:
    """把请求体转换为保护规则命令对象。"""
    return ProtectionRuleCommand(
        scope=str(data["scope"]),
        resource_type=str(data["resource_type"]),
        selector=dict(data["selector"]),
        enabled=bool(data["enabled"]),
    )


def _can_manage_global(user) -> bool:
    """判断用户是否具备管理全局保护规则的权限。"""
    return authz.check_user_permission(user, PERM_MANAGE_GLOBAL_MAINTENANCE_PROTECTION)


def list_rules(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """列出全局与节点作用域的保护规则。"""
    try:
        user = _actor(request)
        node = _node(user, node_uuid, PERM_VIEW_NODE_SYSTEM_MAINTENANCE)
        rules = MaintenanceProtectionRule.objects.filter(Q(scope="global") | Q(scope="node", node=node)).order_by("scope", "resource_type", "pk")
        return api_success(data={"items": [_data(rule) for rule in rules]})
    except LookupError as exc:
        return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc:
        return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def create_rule(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """创建保护规则。"""
    try:
        user = _actor(request)
        _node(user, node_uuid, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        rule = MaintenanceProtectionRuleService.create(
            node_uuid=node_uuid, command=_command(request.validated_data), actor=user,
            can_manage_global=_can_manage_global(user),
        )
        return api_success(data=_data(rule), http_status=201)
    except LookupError as exc:
        return api_fail(message=str(exc), code="NODE_NOT_FOUND", http_status=404)
    except PermissionError as exc:
        return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def update_rule(request: HttpRequest, *, node_uuid: str, rule_id: int) -> HttpResponse:
    """更新保护规则。"""
    try:
        user = _actor(request)
        _node(user, node_uuid, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        rule = MaintenanceProtectionRuleService.update(
            rule_id=rule_id, node_uuid=node_uuid, command=_command(request.validated_data), actor=user,
            can_manage_global=_can_manage_global(user),
        )
        return api_success(data=_data(rule))
    except LookupError as exc:
        return api_fail(message=str(exc), code="MAINTENANCE_PROTECTION_RULE_NOT_FOUND", http_status=404)
    except PermissionError as exc:
        return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)


def delete_rule(request: HttpRequest, *, node_uuid: str, rule_id: int) -> HttpResponse:
    """删除保护规则。"""
    try:
        user = _actor(request)
        _node(user, node_uuid, PERM_MANAGE_NODE_SYSTEM_MAINTENANCE)
        MaintenanceProtectionRuleService.delete(
            rule_id=rule_id, node_uuid=node_uuid, actor=user,
            can_manage_global=_can_manage_global(user),
        )
        return api_success(data={"rule_id": rule_id, "deleted": True})
    except LookupError as exc:
        return api_fail(message=str(exc), code="MAINTENANCE_PROTECTION_RULE_NOT_FOUND", http_status=404)
    except PermissionError as exc:
        return api_fail(message=str(exc), code="PERMISSION_DENIED", http_status=403)
