"""节点安装任务的 SSE 事件流发布与订阅端点。"""
from __future__ import annotations

from typing import Any
from uuid import UUID

from django.db import transaction
from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.util.logger import Log
from src.util.secret_masking import mask_sensitive_fields
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket


NODE_INSTALL_TASK_STREAM_CHANNEL = "node-install-tasks"
NODE_INSTALL_TASK_STREAM_EVENT = "node_install.task.changed"
NODE_INSTALL_TASK_STREAM_PATH = "/api/nodes/installs/streams/tasks/sse"
NODE_INSTALL_TASK_STREAM_PURPOSE = "node_install_tasks"


def install_channel(node_uuid: str) -> str:
    """构造节点安装任务 SSE 的事件频道名。"""
    return f"{NODE_INSTALL_TASK_STREAM_CHANNEL}-{UUID(node_uuid).hex}"


def authorized_install_channel(payload: dict | None, node_uuid: str) -> str:
    """校验调用者对节点的访问权限后返回 SSE 频道名，无权限时返回空串。"""
    from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService

    if not payload or not node_uuid:
        return ""
    try:
        channel = install_channel(node_uuid)
        NodeInstallerService.require_node_access(node_uuid, actor_id=int(payload.get("user_id") or 0))
    except (ValueError, TypeError, PermissionError):
        return ""
    return channel


def _redact_mapping(value: Any) -> Any:
    """对字典值做敏感字段脱敏，非字典值原样返回。"""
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
    """向 SSE 订阅者发布节点安装任务变更事件。"""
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

    publish_compatible_sse_event(
        install_channel(str(payload["node_uuid"])),
        NODE_INSTALL_TASK_STREAM_EVENT,
        payload, logger=Log, log_prefix="NodeInstallSSE",
    )


def schedule_install_task_event(task_id: str, **kwargs) -> None:
    """在当前数据库事务提交后再发布节点安装任务事件。"""
    transaction.on_commit(lambda: publish_install_task_event(task_id, **kwargs))


class NodeInstallTaskStreamSSEView(View):
    """节点安装任务 SSE 订阅端点。"""

    def get(self, request: HttpRequest) -> HttpResponse:
        """校验 ws_ticket 与节点访问权限后返回 SSE 事件流响应。"""
        ticket = request.GET.get("ws_ticket", "")
        if not ticket:
            return HttpResponseForbidden("ws_ticket required")

        payload = consume_ws_ticket(
            ticket,
            expected_path=NODE_INSTALL_TASK_STREAM_PATH,
            expected_purpose=NODE_INSTALL_TASK_STREAM_PURPOSE,
        )
        channel = authorized_install_channel(payload, request.GET.get("node_uuid", ""))
        if not channel:
            return HttpResponseForbidden("invalid ws_ticket")

        if not supports_grip_response(request):
            return streaming_sse_response(channel, request=request)

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        return django_eventstream.views.events(
            request,
            channels=[channel],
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
