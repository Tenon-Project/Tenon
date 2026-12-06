from __future__ import annotations

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View

from src.apps.install.api.install_state import is_system_installed
from src.util.logger import Log
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_response, supports_grip_response


INSTALL_PROGRESS_STREAM_CHANNEL = "system-install-progress"
INSTALL_PROGRESS_STREAM_EVENT = "install.progress.changed"
INSTALL_PROGRESS_STREAM_PATH = "/api/install/stream/sse"


def publish_install_progress_event(payload: dict) -> dict:
    """Publish a redacted install progress event for the pre-auth install wizard."""

    return publish_compatible_sse_event(
        INSTALL_PROGRESS_STREAM_CHANNEL,
        INSTALL_PROGRESS_STREAM_EVENT,
        payload,
        logger=Log,
        log_prefix="InstallSSE",
    )


class InstallProgressStreamSSEView(View):
    """Pre-auth system install progress SSE endpoint.

    仅在未安装状态下可达：安装完成后该流不再承载任何事件，直接拒绝
    以收紧匿名暴露面。
    """

    def get(self, request: HttpRequest) -> HttpResponse:
        try:
            if is_system_installed():
                return HttpResponseForbidden("system already installed")
        except Exception:
            # 状态不可判定时保持 fail-closed：不提供匿名流。
            return HttpResponseForbidden("install state unavailable")

        if not supports_grip_response(request):
            return streaming_sse_response(INSTALL_PROGRESS_STREAM_CHANNEL, request=request)

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        return django_eventstream.views.events(
            request,
            channels=[INSTALL_PROGRESS_STREAM_CHANNEL],
        )


__all__ = [
    "INSTALL_PROGRESS_STREAM_CHANNEL",
    "INSTALL_PROGRESS_STREAM_EVENT",
    "INSTALL_PROGRESS_STREAM_PATH",
    "InstallProgressStreamSSEView",
    "publish_install_progress_event",
]
