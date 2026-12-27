"""大屏 SSE 数据推送。

共享频道 ``screen`` 只承载"数据已变化"的中性刷新信号：真正的数据由每条连接自己的
生产者按该连接票据所属用户的当前可见范围生成，因此不同权限的用户不会互相看到对方
的节点、集群与审计数据，撤权后也会在下一次生成时立即生效。
"""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.utils import timezone
from django.views import View

from src.util.logger import Log
from src.util.sse_stream import (
    publish_compatible_sse_event,
    streaming_sse_producer_response,
    supports_grip_response,
)
from src.util.ticketUtils import consume_ws_ticket


SCREEN_STREAM_CHANNEL = "screen"
SCREEN_STREAM_EVENT = "screen_update"
SCREEN_STREAM_PATH = "/api/screen/stream"
SCREEN_STREAM_PURPOSE = "screen_stream"
SCREEN_STREAM_REFRESH_TYPE = "refresh"
SCREEN_STREAM_INTERVAL_SECONDS = 20.0
SCREEN_STREAM_MIN_INTERVAL_SECONDS = 2.0


def _user_has_view_data_screen(user_id: int) -> bool:
    """校验票据持有用户是否具有 ``screen.read`` 权限。

    数据大屏门票仅校验票据本身不够，必须在消费端再次确认用户权限，
    防止低权用户在权限被回收后仍能复用未过期票据。

    Args:
        user_id: 票据中持有的用户 ID。

    Returns:
        拥有 ``screen.read`` 权限返回 True，否则 False。
    """
    if not user_id:
        return False
    try:
        from src.apps.auth.service import check_permission, get_permissions, is_super_admin_user
        from src.apps.core.contracts.auth import AuthPrincipal
        principal = AuthPrincipal.from_user(
            user_id=int(user_id),
            username="",
            permissions=get_permissions(int(user_id)),
            is_superuser=is_super_admin_user(int(user_id)),
        )
        return check_permission(principal, "screen.read")
    except Exception as exc:
        Log.warning(f"[ScreenSSE] 校验 viewDataScreen 权限失败: {exc}")
        return False


def build_screen_stream_producer(user_id: int) -> Callable[[], list[tuple[str, Any]]]:
    """构造单条连接的按用户过滤数据生产者。

    生产者每一轮都重新做权限判定与资源可见范围过滤，因此票据未过期但用户已被
    撤权时不会继续收到任何数据。

    Args:
        user_id: 该连接票据所属的用户主键。

    Returns:
        无参生产者，返回该连接本轮需要推送的 ``(event, data)`` 列表。
    """

    def produce() -> list[tuple[str, Any]]:
        """生成当前连接用户本轮可见的大屏 SSE 事件列表。

        Returns:
            ``(event, data)`` 二元组列表；无权限时返回空列表。
        """
        from src.apps.screen.api.screen import aggregate_screen_data
        from src.apps.screen.hooks.processor import process_screen_data

        snapshot = aggregate_screen_data(user_id)
        if not snapshot.authorized:
            return []
        return [(SCREEN_STREAM_EVENT, process_screen_data(snapshot.data))]

    return produce


def push_screen_data() -> int:
    """向 ``screen`` 频道发布刷新信号。

    信号不含节点、集群、审计等业务数据，只用于唤醒各连接的生产者重新生成
    属于自己的快照。

    Returns:
        发布成功返回 1，出现异常返回 0。
    """
    try:
        publish_compatible_sse_event(
            SCREEN_STREAM_CHANNEL,
            SCREEN_STREAM_EVENT,
            {"type": SCREEN_STREAM_REFRESH_TYPE, "time": timezone.now().isoformat()},
            logger=Log,
            log_prefix="ScreenSSE",
        )
        return 1
    except Exception as e:
        Log.warning(f"[ScreenSSE] 推送失败: {e}")
    return 0


class ScreenStreamSSEView(View):
    """数据大屏 SSE 订阅端点。

    非 GRIP 部署由本进程按连接票据用户逐轮生成数据；GRIP 部署只能转发频道内容，
    因此连接收到的是中性刷新信号，客户端据此走 HTTP 全局接口取回自己可见的数据。
    """

    def get(self, request: HttpRequest) -> HttpResponse:
        """校验一次性票据并建立数据大屏 SSE 订阅响应。

        Args:
            request: 携带 ``ws_ticket`` 查询参数的 GET 请求。

        Returns:
            SSE 流式响应；票据无效、权限不足或 SSE 不可用时返回对应错误响应。
        """
        ticket = request.GET.get("ws_ticket", "")
        if not ticket:
            return HttpResponseForbidden("ws_ticket required")

        payload = consume_ws_ticket(
            ticket,
            expected_path=SCREEN_STREAM_PATH,
            expected_purpose=SCREEN_STREAM_PURPOSE,
        )
        if not payload:
            return HttpResponseForbidden("invalid ws_ticket")

        # 票据合法仍需二次校验数据大屏权限，避免低权用户复用未过期票据。
        try:
            ticket_user_id = int(payload.get("user_id") or 0)
        except (TypeError, ValueError):
            ticket_user_id = 0
        if not _user_has_view_data_screen(ticket_user_id):
            return HttpResponseForbidden("permission denied")

        if not supports_grip_response(request):
            return streaming_sse_producer_response(
                SCREEN_STREAM_CHANNEL,
                build_screen_stream_producer(ticket_user_id),
                interval_seconds=SCREEN_STREAM_INTERVAL_SECONDS,
                min_interval_seconds=SCREEN_STREAM_MIN_INTERVAL_SECONDS,
            )

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        return django_eventstream.views.events(request, channels=[SCREEN_STREAM_CHANNEL])


__all__ = [
    "SCREEN_STREAM_CHANNEL",
    "SCREEN_STREAM_EVENT",
    "SCREEN_STREAM_INTERVAL_SECONDS",
    "SCREEN_STREAM_MIN_INTERVAL_SECONDS",
    "SCREEN_STREAM_PATH",
    "SCREEN_STREAM_PURPOSE",
    "SCREEN_STREAM_REFRESH_TYPE",
    "ScreenStreamSSEView",
    "build_screen_stream_producer",
    "push_screen_data",
]
