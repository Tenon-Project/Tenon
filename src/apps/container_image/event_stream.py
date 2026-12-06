from __future__ import annotations

from django.db import transaction
from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.util.logger import Log
from src.util.permissions import PERM_MANAGE_CONTAINER_IMAGE
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response
from src.util.ticketUtils import consume_ws_ticket


CONTAINER_IMAGE_TASK_STREAM_CHANNEL = "container-image-tasks"
CONTAINER_IMAGE_TASK_STREAM_EVENT = "container_image.task.changed"
CONTAINER_IMAGE_TASK_STREAM_PATH = "/api/container-images/streams/tasks/sse"
CONTAINER_IMAGE_TASK_STREAM_PURPOSE = "container_image_tasks"


def publish_container_image_task_event(
    task_type: str,
    task_id: str,
    *,
    status: str = "",
    progress: dict | None = None,
    image_id: str = "",
    error_message: str = "",
    data: dict | None = None,
) -> None:
    """通知容器镜像任务状态有变化。"""

    payload = {
        "task_type": task_type,
        "task_id": str(task_id),
    }
    if status:
        payload["status"] = status
    if progress is not None:
        payload["progress"] = progress
    if image_id:
        payload["image_id"] = image_id
    if error_message:
        payload["error_message"] = error_message
    if data:
        payload.update(data)
    publish_compatible_sse_event(
        CONTAINER_IMAGE_TASK_STREAM_CHANNEL,
        CONTAINER_IMAGE_TASK_STREAM_EVENT,
        payload,
        logger=Log,
        log_prefix="ContainerImageSSE",
    )


def schedule_container_image_task_event(
    task_type: str,
    task_id: str,
    *,
    status: str = "",
    progress: dict | None = None,
    image_id: str = "",
    error_message: str = "",
    data: dict | None = None,
) -> None:
    """在事务提交后推送容器镜像任务 SSE 事件。"""
    transaction.on_commit(
        lambda: publish_container_image_task_event(
            task_type,
            task_id,
            status=status,
            progress=progress,
            image_id=image_id,
            error_message=error_message,
            data=data,
        )
    )


class ContainerImageTaskStreamSSEView(View):
    """容器镜像任务 SSE 订阅端点。"""

    def get(self, request: HttpRequest) -> HttpResponse:
        ticket = request.GET.get("ws_ticket", "")
        if not ticket:
            return HttpResponseForbidden("ws_ticket required")

        payload = consume_ws_ticket(
            ticket,
            expected_path=CONTAINER_IMAGE_TASK_STREAM_PATH,
            expected_purpose=CONTAINER_IMAGE_TASK_STREAM_PURPOSE,
        )
        if not payload:
            return HttpResponseForbidden("invalid ws_ticket")

        # 订阅任务事件流要求容器镜像管理权限，否则等于旁路读取他人构建状态
        principal = request.principal
        if principal is not None and not principal.is_super_admin:
            if PERM_MANAGE_CONTAINER_IMAGE not in (principal.permissions or ()):
                return HttpResponseForbidden("permission denied")

        if not supports_grip_response(request):
            return streaming_sse_response(CONTAINER_IMAGE_TASK_STREAM_CHANNEL, request=request)

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        return django_eventstream.views.events(request, channels=[CONTAINER_IMAGE_TASK_STREAM_CHANNEL])


__all__ = [
    "CONTAINER_IMAGE_TASK_STREAM_CHANNEL",
    "CONTAINER_IMAGE_TASK_STREAM_EVENT",
    "CONTAINER_IMAGE_TASK_STREAM_PATH",
    "CONTAINER_IMAGE_TASK_STREAM_PURPOSE",
    "ContainerImageTaskStreamSSEView",
    "publish_container_image_task_event",
    "schedule_container_image_task_event",
]
