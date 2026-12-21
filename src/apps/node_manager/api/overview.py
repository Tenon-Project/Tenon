"""节点总览 REST API（替代原 WS ``node_control`` 的 ``init`` 握手数据）。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.group.manager.models import NodeGroupMembership
from src.apps.node_manager.models import Node, Node_BaseInfo
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.node_manager.utils.tagUtil import get_node_tags
from src.apps.node_manager.utils.node_cache import get_node_usage, is_node_gateway_online
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_NODE_VIEW
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_fail, api_success, i18n_text
from src.util.messages import MSG_NODE_NOT_FOUND, MSG_NODE_PERMISSION_DENIED, MSG_NOT_LOGGED_IN


def get_node_overview(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    """GET /api/nodes/<node_uuid>/overview — 返回节点基础信息与最新实时遥测快照。"""
    user_id = get_user_id_from_request(request)
    user = get_user_by_id(user_id) if user_id else None
    if user is None:
        return api_error(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            code="TOKEN_MISSING",
            http_status=403,
        )

    node = Node.objects.select_related("group").filter(uuid=node_uuid).first()
    if node is None:
        return api_fail(
            message=i18n_text(MSG_NODE_NOT_FOUND, fallback="节点不存在"),
            code="NODE_NOT_FOUND",
            http_status=404,
        )

    if not is_node_available_for_user(user, node, permission_code=PERM_NODE_VIEW):
        return api_fail(
            message=i18n_text(MSG_NODE_PERMISSION_DENIED, fallback="当前无权限访问该节点"),
            code="PERMISSION_DENIED",
            http_status=403,
        )

    base_info = Node_BaseInfo.objects.filter(node=node).first()
    node_online = is_node_gateway_online(
        str(node.uuid),
        persisted_online=bool(base_info and base_info.online),
    )

    node_system_info = None
    if base_info is not None:
        node_system_info = {
            "hostname": base_info.hostname,
            "system_type": base_info.system,
            "system_version": base_info.system_release,
            "system_build_version": base_info.system_build_version,
            "system_boot_time": base_info.boot_time.isoformat() if base_info.boot_time else None,
            "cpu_architecture": base_info.architecture,
            "memory_total": base_info.memory_total,
            "swap_total": base_info.swap_total,
            "core_count": base_info.core_count,
            "processor_count": base_info.processor_count,
        }

    membership = NodeGroupMembership.objects.filter(node=node, primary=True).select_related("group").first()
    node_group = membership.group if membership else node.group

    from src.apps.node_manager.models import NodeMaintenanceWindow
    from src.apps.node_manager.services.node_installer.artifacts import (
        is_upgrade_available,
        latest_available_agent_version,
    )
    agent_version = str((base_info.node_version if base_info else "") or "").strip()
    latest_agent_ver = latest_available_agent_version()
    active_window = NodeMaintenanceWindow.objects.filter(
        node=node, status__in=NodeMaintenanceWindow.ACTIVE_STATUSES
    ).order_by("-requested_at").first()

    usage = get_node_usage(str(node.uuid))
    default_audit_publisher.write_access_log(
        user_id,
        request,
        "节点概览",
        f"查看节点 {node.name}({node.uuid}) 实时概览",
    )
    return api_success(data={
        "base_info": {
            "node_uuid": str(node.uuid),
            "node_name": node.name,
            "node_online": node_online,
            "node_description": node.description,
            "node_group_id": node_group.id if node_group else None,
            "node_group": node_group.name if node_group else None,
            "node_tags": list(get_node_tags(node)),
            "node_system_info": node_system_info,
            "agent_version": agent_version,
            "latest_agent_version": latest_agent_ver,
            "upgrade_available": is_upgrade_available(agent_version, latest_agent_ver),
            "delete_state": node.delete_state,
            "delete_task_id": node.delete_task_id,
            "maintenance_window": {
                "window_id": str(active_window.window_id),
                "status": active_window.status,
                "reason": active_window.reason,
                "expires_at": active_window.expires_at.isoformat() if active_window.expires_at else None,
            } if active_window else None,
            # 节点握手持久化的功能开关集合（布尔开关 + 少量非敏感配置项，无密钥）。
            # 前端据此在节点控制面板隐藏节点侧未启用的功能域，避免展示不可用面板。
            "safe_flags": dict(node.safe_flags or {}),
        },
        "usage": usage,
    })
