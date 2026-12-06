from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.apps.core.authz.service import default_authorization_service as authz
from src.apps.node_manager.models import ClusterMaintenanceRun, Node
from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.permissions import PERM_EXECUTE_CLUSTER_MAINTENANCE, PERM_VIEW_CLUSTER_MAINTENANCE
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket


CLUSTER_MAINTENANCE_RUN_STREAM_EVENT = "cluster.maintenance.run.changed"
CLUSTER_MAINTENANCE_RUN_STREAM_PURPOSE = "cluster_maintenance_run"


def stream_path(run_id: str) -> str:
    return f"/api/cluster-maintenance-runs/{run_id}/stream/sse"


def stream_channel(run_id: str) -> str:
    return f"cluster-maintenance-run-{run_id}"


def publish_run_changed(run: ClusterMaintenanceRun, phase: str) -> None:
    publish_compatible_sse_event(
        stream_channel(str(run.run_id)),
        CLUSTER_MAINTENANCE_RUN_STREAM_EVENT,
        {"run_id": str(run.run_id), "status": run.status, "phase": phase},
    )


class ClusterMaintenanceRunStreamSSEView(View):
    def get(self, request: HttpRequest, run_id) -> HttpResponse:
        path = stream_path(str(run_id))
        ticket = consume_ws_ticket(
            request.GET.get("ws_ticket", ""),
            expected_path=path,
            expected_purpose=CLUSTER_MAINTENANCE_RUN_STREAM_PURPOSE,
        )
        if not ticket or str(ticket.get("session_id") or "") != str(run_id):
            return HttpResponseForbidden("invalid ws_ticket")
        user = get_user_by_id(ticket.get("user_id"))
        if user is None or not (
            authz.check_user_permission(user, PERM_VIEW_CLUSTER_MAINTENANCE)
            or authz.check_user_permission(user, PERM_EXECUTE_CLUSTER_MAINTENANCE)
        ):
            return HttpResponseForbidden("permission denied")
        run = ClusterMaintenanceRun.objects.filter(run_id=run_id).first()
        if run is None:
            return HttpResponseNotFound("cluster maintenance run not found")
        target_ids = [str(item.get("node_uuid") or "") for item in run.target_snapshot]
        nodes = list(Node.objects.filter(uuid__in=target_ids))
        if len(nodes) != len(target_ids) or not all(is_node_available_for_user(user, node) for node in nodes):
            return HttpResponseForbidden("permission denied")
        if not supports_grip_response(request):
            return streaming_sse_response(stream_channel(str(run_id)), request=request)
        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")
        return django_eventstream.views.events(request, channels=[stream_channel(str(run_id))])
