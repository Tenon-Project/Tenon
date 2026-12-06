"""节点系统维护任务的受权 SSE 状态流。"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.apps.node_manager.models import NodeMaintenanceOperation
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.apps.core.authz.service import default_authorization_service
from src.util.permissions import PERM_VIEW_NODE_SYSTEM_MAINTENANCE
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket

STREAM_EVENT = "node.system_maintenance"
STREAM_PURPOSE = "node_system_maintenance"


def stream_path(operation_id: str) -> str:
    return f"/api/nodes/system-maintenance/operations/{operation_id}/stream"


def stream_channel(operation_id: str) -> str:
    return f"node-system-maintenance-{operation_id}"


def publish_maintenance_event(operation_id: str, data: dict[str, object]) -> None:
    publish_compatible_sse_event(stream_channel(operation_id), STREAM_EVENT, {"operation_id": operation_id, **data})


class NodeSystemMaintenanceStreamSSEView(View):
    def get(self, request: HttpRequest, operation_id: str) -> HttpResponse:
        path = stream_path(str(operation_id))
        ticket = consume_ws_ticket(request.GET.get("ws_ticket", ""), expected_path=path, expected_purpose=STREAM_PURPOSE)
        if not ticket or str(ticket.get("session_id") or "") != str(operation_id):
            return HttpResponseForbidden("invalid ws_ticket")
        actor = get_user_by_id(ticket.get("user_id"))
        operation = NodeMaintenanceOperation.objects.select_related("node").filter(operation_id=operation_id).first()
        if actor is None or operation is None or not default_authorization_service.check_user_permission(actor, PERM_VIEW_NODE_SYSTEM_MAINTENANCE) or not is_node_available_for_user(actor, operation.node):
            return HttpResponseNotFound("maintenance operation not found")
        if not supports_grip_response(request):
            return streaming_sse_response(stream_channel(str(operation_id)), request=request)
        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")
        return django_eventstream.views.events(request, channels=[stream_channel(str(operation_id))])
