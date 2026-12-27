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
    """返回滚动维护任务对应的 SSE 流 URL 路径。

    Args:
        run_id: 滚动维护任务标识。

    Returns:
        该任务对应的 SSE 流 URL 路径。
    """
    return f"/api/cluster-maintenance-runs/{run_id}/stream/sse"


def stream_channel(run_id: str) -> str:
    """返回推送滚动维护任务状态更新的 SSE 频道名称。

    Args:
        run_id: 滚动维护任务标识。

    Returns:
        该任务对应的 SSE 频道名称。
    """
    return f"cluster-maintenance-run-{run_id}"


def publish_run_changed(run: ClusterMaintenanceRun, phase: str) -> None:
    """为滚动维护任务发布 ``cluster.maintenance.run.changed`` SSE 事件。

    事件载荷包含任务 ID、当前状态以及指定阶段，通过 ``publish_compatible_sse_event``
    投递至对应频道。

    Args:
        run: 状态发生变化的滚动维护任务实例。
        phase: 事件载荷中报告的生命周期阶段名称。
    """
    publish_compatible_sse_event(
        stream_channel(str(run.run_id)),
        CLUSTER_MAINTENANCE_RUN_STREAM_EVENT,
        {"run_id": str(run.run_id), "status": run.status, "phase": phase},
    )


class ClusterMaintenanceRunStreamSSEView(View):
    """推送滚动维护任务状态变更的 SSE 视图。"""

    def get(self, request: HttpRequest, run_id) -> HttpResponse:
        """校验 SSE 票据与访问权限后建立任务变更事件流。

        Args:
            request: 携带 ``ws_ticket`` 查询参数的 HTTP 请求。
            run_id: 目标滚动维护任务 UUID。

        Returns:
            SSE 流式响应；鉴权失败、任务不存在或 SSE 不可用时返回 403/404 响应。
        """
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
