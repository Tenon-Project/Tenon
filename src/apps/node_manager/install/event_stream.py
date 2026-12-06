from __future__ import annotations

from typing import Any

from django.db import transaction
from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.util.logger import Log
from src.util.secret_masking import mask_sensitive_fields
from src.util.sse_stream import publish_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket


NODE_INSTALL_TASK_STREAM_CHANNEL = "node-install-tasks"
NODE_INSTALL_TASK_STREAM_EVENT = "node_install.task.changed"
NODE_INSTALL_TASK_STREAM_PATH = "/api/nodes/installs/streams/tasks/sse"
NODE_INSTALL_TASK_STREAM_PURPOSE = "node_install_tasks"


def _redact_mapping(value: Any) -> Any:
    if isinstance(value, dict):
        return mask_sensitive_fields(value)
    return value


def publish_install_task_event(
    task_id: str,
    *,
    node_uuid: str = "",
    node_name: str = "",
    action: int | str | None = None,
    status: int | str | None = None,
    step: str = "",
    progress: dict | None = None,
    log: dict | None = None,
    error_message: str = "",
    data: dict | None = None,
) -> None:
    """Publish a node install task change event to SSE subscribers."""
    payload: dict[str, Any] = {"task_id": str(task_id)}
    if node_uuid:
        payload["node_uuid"] = str(node_uuid)
    if node_name:
        payload["node_name"] = str(node_name)
    if action is not None and action != "":
        payload["action"] = action
    if status is not None and status != "":
        payload["status"] = status
    if step:
        payload["step"] = str(step)
    if progress is not None:
        payload["progress"] = progress
    if log is not None:
        payload["log"] = _redact_mapping(log)
    if error_message:
        payload["error_message"] = str(error_message)
    if data:
        payload.update(mask_sensitive_fields(dict(data)))

    try:
        import django_eventstream
    except ImportError:
        Log.debug("[NodeInstallSSE] django-eventstream 未安装，仅推送本地 SSE")
    else:
        django_eventstream.send_event(
            NODE_INSTALL_TASK_STREAM_CHANNEL,
            NODE_INSTALL_TASK_STREAM_EVENT,
            payload,
        )
    publish_sse_event(
        NODE_INSTALL_TASK_STREAM_CHANNEL,
        NODE_INSTALL_TASK_STREAM_EVENT,
        payload,
    )


def schedule_install_task_event(task_id: str, **kwargs) -> None:
    """Publish the node install task event after the current DB transaction commits."""
    transaction.on_commit(lambda: publish_install_task_event(task_id, **kwargs))


class NodeInstallTaskStreamSSEView(View):
    """Node install task SSE subscription endpoint."""

    def get(self, request: HttpRequest) -> HttpResponse:
        ticket = request.GET.get("ws_ticket", "")
        if not ticket:
            return HttpResponseForbidden("ws_ticket required")

        payload = consume_ws_ticket(
            ticket,
            expected_path=NODE_INSTALL_TASK_STREAM_PATH,
            expected_purpose=NODE_INSTALL_TASK_STREAM_PURPOSE,
        )
        if not payload:
            return HttpResponseForbidden("invalid ws_ticket")

        if not supports_grip_response(request):
            return streaming_sse_response(NODE_INSTALL_TASK_STREAM_CHANNEL, request=request)

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        return django_eventstream.views.events(
            request,
            channels=[NODE_INSTALL_TASK_STREAM_CHANNEL],
        )


__all__ = [
    "NODE_INSTALL_TASK_STREAM_CHANNEL",
    "NODE_INSTALL_TASK_STREAM_EVENT",
    "NODE_INSTALL_TASK_STREAM_PATH",
    "NODE_INSTALL_TASK_STREAM_PURPOSE",
    "NodeInstallTaskStreamSSEView",
    "publish_install_task_event",
    "schedule_install_task_event",
]
