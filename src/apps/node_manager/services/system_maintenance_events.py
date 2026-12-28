"""节点系统维护任务的受权 SSE 状态流。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.apps.node_manager.install.event_stream import install_channel
from src.apps.node_manager.models import NodeAgentUpgradeOperation, NodeMaintenanceOperation
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.apps.core.authz.service import default_authorization_service
from src.util.permissions import PERM_EDIT_NODE, PERM_NODE_VIEW, PERM_VIEW_NODE_SYSTEM_MAINTENANCE
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket

STREAM_EVENT = "node.system_maintenance"
STREAM_PURPOSE = "node_system_maintenance"
AGENT_UPGRADE_STREAM_EVENT = "node_agent.upgrade.changed"


def stream_path(operation_id: str) -> str:
    """构造维护操作状态流的 SSE 路径（用于票据校验与订阅）。"""
    return f"/api/nodes/system-maintenance/operations/{operation_id}/stream"


def stream_channel(operation_id: str) -> str:
    """构造维护操作状态流的频道名。"""
    return f"node-system-maintenance-{operation_id}"


def publish_maintenance_event(operation_id: str, data: dict[str, object]) -> None:
    """向维护操作状态流发布事件。"""
    publish_compatible_sse_event(stream_channel(operation_id), STREAM_EVENT, {"operation_id": operation_id, **data})


def _serialize_agent_upgrade_snapshot(operation: NodeAgentUpgradeOperation) -> dict[str, object]:
    """把 Agent 升级操作序列化为 SSE 事件载荷。"""
    return {
        "operation_id": str(operation.operation_id),
        "node_uuid": str(operation.node_id),
        "request_id": str(operation.request_id),
        "target_version": operation.target_version,
        "status": operation.status,
        "result": operation.result,
        "error_code": operation.error_code,
        "error_message": operation.error_message,
        "created_at": operation.created_at.isoformat() if operation.created_at else None,
        "deadline_at": operation.deadline_at.isoformat() if operation.deadline_at else None,
        "sent_at": operation.sent_at.isoformat() if operation.sent_at else None,
        "started_at": operation.started_at.isoformat() if operation.started_at else None,
        "completed_at": operation.completed_at.isoformat() if operation.completed_at else None,
    }


def publish_agent_upgrade_event(operation: NodeAgentUpgradeOperation, *, phase: str) -> None:
    """将 gRPC Agent 升级状态推进同步推送至操作维度 SSE 与节点任务维度 SSE。"""
    operation_id = str(operation.operation_id)
    node_uuid = str(operation.node_id)
    snapshot = _serialize_agent_upgrade_snapshot(operation)
    payload: dict[str, object] = {
        "operation_id": operation_id,
        "node_uuid": node_uuid,
        "event": "agent_upgrade",
        "phase": phase,
        "status": operation.status,
        "operation": snapshot,
    }
    publish_compatible_sse_event(stream_channel(operation_id), STREAM_EVENT, payload)
    publish_compatible_sse_event(install_channel(node_uuid), AGENT_UPGRADE_STREAM_EVENT, payload)


class NodeSystemMaintenanceStreamSSEView(View):
    """维护操作状态的受权 SSE 视图：票据校验、权限裁决与事件流订阅。"""

    def get(self, request: HttpRequest, operation_id: str) -> HttpResponse:
        """校验 WS 票据与权限后返回操作状态流；无权限时以 404 伪装不可见。"""
        path = stream_path(str(operation_id))
        ticket = consume_ws_ticket(request.GET.get("ws_ticket", ""), expected_path=path, expected_purpose=STREAM_PURPOSE)
        if not ticket or str(ticket.get("session_id") or "") != str(operation_id):
            return HttpResponseForbidden("invalid ws_ticket")
        actor = get_user_by_id(ticket.get("user_id"))
        if actor is None:
            return HttpResponseNotFound("maintenance operation not found")
        operation = NodeMaintenanceOperation.objects.select_related("node").filter(operation_id=operation_id).first()
        if operation is not None:
            authorized = (
                default_authorization_service.check_user_permission(actor, PERM_VIEW_NODE_SYSTEM_MAINTENANCE)
                and is_node_available_for_user(actor, operation.node)
            )
        else:
            upgrade_op = NodeAgentUpgradeOperation.objects.select_related("node").filter(operation_id=operation_id).first()
            if upgrade_op is None:
                return HttpResponseNotFound("maintenance operation not found")
            authorized = (
                is_node_available_for_user(actor, upgrade_op.node, permission_code=PERM_VIEW_NODE_SYSTEM_MAINTENANCE)
                or is_node_available_for_user(actor, upgrade_op.node, permission_code=PERM_EDIT_NODE)
                or is_node_available_for_user(actor, upgrade_op.node, permission_code=PERM_NODE_VIEW)
            )
        if not authorized:
            return HttpResponseNotFound("maintenance operation not found")
        if not supports_grip_response(request):
            return streaming_sse_response(stream_channel(str(operation_id)), request=request)
        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")
        return django_eventstream.views.events(request, channels=[stream_channel(str(operation_id))])
