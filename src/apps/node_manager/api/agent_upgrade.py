from django.http import HttpRequest, HttpResponse

from src.apps.node_manager.models import Node, NodeAgentUpgradeOperation
from src.apps.node_manager.services.agent_upgrade import AgentUpgradeError, AgentUpgradeRequest, AgentUpgradeService, operation_to_dict
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_MANAGE_NODE_SYSTEM_MAINTENANCE, PERM_VIEW_NODE_SYSTEM_MAINTENANCE
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_fail, api_success


def operations(request: HttpRequest, *, node_uuid: str) -> HttpResponse:
    user = get_user_by_id(get_user_id_from_request(request))
    if user is None:
        return api_fail(message="账户未登录", code="TOKEN_MISSING", http_status=403)
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return api_fail(message="节点不存在", code="NODE_NOT_FOUND", http_status=404)
    if request.method == "GET":
        if not is_node_available_for_user(user, node, permission_code=PERM_VIEW_NODE_SYSTEM_MAINTENANCE):
            return api_fail(message="没有查看 Agent 升级记录的权限", code="PERMISSION_DENIED", http_status=403)
        rows = NodeAgentUpgradeOperation.objects.filter(node=node).order_by("-created_at")[:50]
        return api_success(data={"items": [operation_to_dict(row) for row in rows]})
    if not is_node_available_for_user(user, node, permission_code=PERM_MANAGE_NODE_SYSTEM_MAINTENANCE):
        return api_fail(message="没有执行 Agent 升级的权限", code="PERMISSION_DENIED", http_status=403)
    data = request.validated_data
    try:
        result = AgentUpgradeService.create(node_uuid=str(node.uuid), command=AgentUpgradeRequest(**data), actor=user)
        return api_success(data=operation_to_dict(result), http_status=202)
    except AgentUpgradeError as exc:
        return api_fail(message=exc.message, code=exc.code, http_status=exc.http_status)
