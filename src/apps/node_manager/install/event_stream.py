"""节点安装任务的 SSE 事件流发布与订阅端点。"""
from __future__ import annotations

import re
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
_BATCH_ID_RE = re.compile(r"^[0-9a-f]{16,64}$")


def install_channel(node_uuid: str) -> str:
    """构造单节点安装任务 SSE 的事件频道名。"""
    return f"{NODE_INSTALL_TASK_STREAM_CHANNEL}-{UUID(node_uuid).hex}"


def batch_channel(batch_id: str) -> str:
    """构造批量安装任务 SSE 的事件频道名。"""
    normalized = str(batch_id or "").strip().lower()
    if not _BATCH_ID_RE.match(normalized):
        raise ValueError("非法 batch_id")
    return f"{NODE_INSTALL_TASK_STREAM_CHANNEL}-batch-{normalized}"


def authorized_install_channel(payload: dict[str, object] | None, node_uuid: str) -> str:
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


def authorized_batch_channel(payload: dict[str, object] | None, batch_id: str) -> str:
    """校验调用者对批量安装批次的访问权限后返回 SSE 频道名，无权限时返回空串。"""
    from src.apps.core.authz.service import default_authorization_service as authz
    from src.apps.node_manager.models import NodeInstallTask
    from src.apps.user_manager.models import User
    from src.util.permissions import PERM_NODE_EDIT, PERM_NODE_VIEW_ALL

    if not payload or not batch_id:
        return ""
    try:
        channel = batch_channel(batch_id)
        actor_id = int(payload.get("user_id") or 0)
    except (ValueError, TypeError):
        return ""
    if not actor_id:
        return ""
    actor = User.objects.filter(id=actor_id, disable=False).first()
    if actor is None or not authz.check_user_permission(actor, PERM_NODE_EDIT):
        return ""
    normalized = str(batch_id).strip().lower()
    qs = NodeInstallTask.objects.filter(batch_id=normalized)
    if not qs.exists():
        return ""
    if authz.check_user_permission(actor, PERM_NODE_VIEW_ALL):
        return channel
    if qs.filter(initiator_id=actor_id).exists():
        return channel
    return ""


def _redact_mapping(value: object) -> object:
    """对字典值做敏感字段脱敏，非字典值原样返回。"""
    if isinstance(value, dict):
        return mask_sensitive_fields(value)
    return value


def publish_install_task_event(
    task_id: str,
    *,
    node_uuid: str = "",
    node_name: str = "",
    batch_id: str = "",
    action: int | str | None = None,
    status: int | str | None = None,
    step: str = "",
    progress: dict[str, object] | None = None,
    log: dict[str, object] | None = None,
    error_message: str = "",
    data: dict[str, object] | None = None,
) -> None:
    """向 SSE 订阅者发布节点安装任务变更事件（含单节点与可选批量频道）。"""
    payload: dict[str, object] = {"task_id": str(task_id)}
    if node_uuid:
        payload["node_uuid"] = str(node_uuid)
    if node_name:
        payload["node_name"] = str(node_name)
    if batch_id:
        payload["batch_id"] = str(batch_id)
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
    resolved_batch_id = str(payload.get("batch_id") or "").strip().lower()
    if resolved_batch_id and _BATCH_ID_RE.match(resolved_batch_id):
        publish_compatible_sse_event(
            batch_channel(resolved_batch_id),
            NODE_INSTALL_TASK_STREAM_EVENT,
            payload, logger=Log, log_prefix="NodeInstallBatchSSE",
        )


def schedule_install_task_event(task_id: str, **kwargs: object) -> None:
    """在当前数据库事务提交后再发布节点安装任务事件。"""
    transaction.on_commit(lambda: publish_install_task_event(task_id, **kwargs))


class NodeInstallTaskStreamSSEView(View):
    """节点安装任务 SSE 订阅端点（支持按 node_uuid 或 batch_id 订阅）。"""

    def get(self, request: HttpRequest) -> HttpResponse:
        """校验 ws_ticket 与节点/批次访问权限后返回 SSE 事件流响应。"""
        ticket = request.GET.get("ws_ticket", "")
        if not ticket:
            return HttpResponseForbidden("ws_ticket required")

        payload = consume_ws_ticket(
            ticket,
            expected_path=NODE_INSTALL_TASK_STREAM_PATH,
            expected_purpose=NODE_INSTALL_TASK_STREAM_PURPOSE,
        )
        node_uuid_param = request.GET.get("node_uuid", "").strip()
        batch_id_param = request.GET.get("batch_id", "").strip()
        if node_uuid_param and batch_id_param:
            return HttpResponseForbidden("node_uuid and batch_id are mutually exclusive")
        if batch_id_param:
            channel = authorized_batch_channel(payload, batch_id_param)
        else:
            channel = authorized_install_channel(payload, node_uuid_param)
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
    "authorized_batch_channel",
    "authorized_install_channel",
    "batch_channel",
    "install_channel",
    "publish_install_task_event",
    "schedule_install_task_event",
]
