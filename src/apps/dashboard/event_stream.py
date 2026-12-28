"""Dashboard SSE 事件流，用于实时推送仪表盘统计数据变更。

使用 django-eventstream 库，遵循 ``apps/container_image/event_stream.py`` 模式。
客户端通过 ``GET /api/dashboard/stream?ws_ticket=<ticket>`` 连接。
"""

import json
import threading
import time

from django.db import close_old_connections, connections, transaction
from django.dispatch import receiver
from django.db.models import Count, Q
from django.db.models.signals import post_save, post_delete

from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.util.logger import Log
from src.util.sse_stream import publish_compatible_sse_event, streaming_sse_producer_response, streaming_sse_response, supports_grip_response


DASHBOARD_STREAM_CHANNEL = "dashboard"
EVENT_NODE_COUNT_CHANGE = "dashboard:node_count_change"
EVENT_ALARM_COUNT_CHANGE = "dashboard:alarm_count_change"
EVENT_MODULE_DATA = "dashboard:module_data"


def _node_count_payload() -> dict:
    """汇总 SSE 推送所需的节点总数、在线数与离线数。

    Returns:
        包含 ``total``、``online`` 和 ``offline`` 计数的字典，异常时返回空字典。
    """
    try:
        counts = Node_BaseInfo.objects.aggregate(total=Count("pk"), online=Count("pk", filter=Q(online=True)))
        total, online = counts["total"], counts["online"]
        offline = total - online
        return {"total": total, "online": online, "offline": offline}
    except Exception as exc:
        Log.warning(f"Dashboard SSE 节点计数获取失败: {exc}")
        return {}


def _alarm_count_payload() -> dict:
    """从缓存汇总最近 60 分钟的告警总数。

    Returns:
        包含 ``total`` 告警计数的字典，异常时返回空字典。
    """
    try:
        from django.core.cache import cache
        import time
        from src.util.cache_keys import CACHE_PREFIX_ALARM_TREND
        current_minute = int(time.time() // 60)
        total = 0
        for i in range(60):
            total += cache.get(f"{CACHE_PREFIX_ALARM_TREND}{current_minute - i}", 0)
        return {"total": int(total)}
    except Exception as exc:
        Log.warning(f"Dashboard SSE 告警计数获取失败: {exc}")
        return {}


_COALESCE_SECONDS = 1.0
_pending_lock = threading.Lock()
_pending_timers: dict[str, threading.Timer] = {}
_last_emit_at: dict[str, float] = {}


def _emit_now(channel: str, event_type: str, payload_factory) -> None:
    """立即发布已合并的 SSE 事件并记录推送时间。

    Args:
        channel: 目标 SSE 频道名称。
        event_type: SSE 事件类型标识。
        payload_factory: 返回事件负载的无参可调用对象。
    """
    with _pending_lock:
        _pending_timers.pop(event_type, None)
        _last_emit_at[event_type] = time.monotonic()
    publish_compatible_sse_event(channel, event_type, payload_factory(), logger=Log, log_prefix="DashboardSSE")


def _emit_on_timer_thread(channel: str, event_type: str, payload_factory) -> None:
    """在定时器线程中发布 SSE 事件并管理数据库连接生命周期。

    Args:
        channel: 目标 SSE 频道名称。
        event_type: SSE 事件类型标识。
        payload_factory: 返回事件负载的无参可调用对象。
    """
    # Django ORM 连接是线程局部对象，短生命周期定时器线程不得将连接或未关闭事务遗留在已退出的线程上。
    close_old_connections()
    try:
        _emit_now(channel, event_type, payload_factory)
    finally:
        connections.close_all()


def _new_emit_timer(wait, channel, event_type, payload_factory):
    """创建用于调度 ``_emit_on_timer_thread`` 的定时器。

    Args:
        wait: 触发前等待的秒数。
        channel: 目标 SSE 频道名称。
        event_type: SSE 事件类型标识。
        payload_factory: 返回事件负载的无参可调用对象。

    Returns:
        已配置但尚未启动的 ``threading.Timer`` 实例。
    """
    return threading.Timer(wait, _emit_on_timer_thread, args=(channel, event_type, payload_factory))


def _emit(channel: str, event_type: str, payload_factory):
    """合并突发变更，使同类事件每秒至多推送一次。

    通过尾随定时器保证最终状态能够送达。

    Args:
        channel: 目标 SSE 频道名称。
        event_type: SSE 事件类型标识。
        payload_factory: 返回事件负载的无参可调用对象。
    """
    with _pending_lock:
        if event_type in _pending_timers:
            return
        wait = _COALESCE_SECONDS - (time.monotonic() - _last_emit_at.get(event_type, 0.0))
        if wait <= 0:
            wait = 0.0
        timer = _new_emit_timer(wait, channel, event_type, payload_factory)
        timer.daemon = True
        _pending_timers[event_type] = timer
    timer.start()


def _emit_after_commit(event_type: str, payload_factory) -> None:
    """在数据库事务提交后调度合并后的 SSE 事件推送。

    Args:
        event_type: SSE 事件类型标识。
        payload_factory: 返回事件负载的无参可调用对象。
    """
    transaction.on_commit(lambda: _emit(DASHBOARD_STREAM_CHANNEL, event_type, payload_factory))


def notify_node_count_changed() -> None:
    """在事务提交后推送节点计数变更通知。

    供绕过 Django ORM 信号的批量更新（例如 ``QuerySet.update``）显式调用。
    """
    _emit_after_commit(EVENT_NODE_COUNT_CHANGE, _node_count_payload)


def notify_alarm_count_changed() -> None:
    """在事务提交后推送告警计数变更通知。"""
    _emit_after_commit(EVENT_ALARM_COUNT_CHANGE, _alarm_count_payload)


@receiver(post_save, sender=Node, dispatch_uid="dashboard_node_save")
@receiver(post_delete, sender=Node, dispatch_uid="dashboard_node_delete")
@receiver(post_save, sender=Node_BaseInfo, dispatch_uid="dashboard_baseinfo_save")
@receiver(post_delete, sender=Node_BaseInfo, dispatch_uid="dashboard_baseinfo_delete")
def on_node_changed(sender, **kwargs):
    """处理节点及基础信息变更信号并通知 SSE 订阅端。

    Args:
        sender: 触发信号的模型类。
        **kwargs: 信号关键字参数。
    """
    notify_node_count_changed()


@receiver(post_save, sender=Node_Event, dispatch_uid="dashboard_alarm_save")
@receiver(post_delete, sender=Node_Event, dispatch_uid="dashboard_alarm_delete")
def on_alarm_changed(sender, **kwargs):
    """处理节点告警事件变更信号并通知 SSE 订阅端。

    Args:
        sender: 触发信号的模型类。
        **kwargs: 信号关键字参数。
    """
    notify_alarm_count_changed()


DASHBOARD_STREAM_PATH = "/api/dashboard/stream"
DASHBOARD_STREAM_PURPOSE = "dashboard_stream"


from django.http import HttpRequest, HttpResponse, HttpResponseForbidden, HttpResponseNotFound
from django.views import View
from src.util.ticketUtils import consume_ws_ticket


def _build_stream_request(user_id: int, username: str):
    """为 SSE 长连接构造携带认证身份的合成请求对象。

    供各数据提供者在常规 HTTP 视图之外按用户权限计算数据。

    Args:
        user_id: 已认证用户的 ID。
        username: 已认证用户的用户名。

    Returns:
        已填充 ``jwt_payload`` 与 ``principal`` 的合成 ``HttpRequest`` 对象。
    """
    from django.http import HttpRequest
    from src.apps.auth.service import build_principal_from_payload
    from src.util.jwtUtils import TokenPayload

    now = time.time()
    payload = TokenPayload(
        jti="dashboard-sse", user_id=user_id, username=username, token_type="access",
        is_node=False, node_uuid=None, iat=now, exp=now + 3600,
    )
    request = HttpRequest()
    request.jwt_payload = payload
    request.principal = build_principal_from_payload(payload)
    return request


def _module_fingerprint(data) -> str:
    """将模块数据确定性序列化为指纹字符串以检测变更。

    Args:
        data: 待计算指纹的模块数据负载。

    Returns:
        ``data`` 的规范化 JSON 字符串表示。
    """
    return json.dumps(data, sort_keys=True, ensure_ascii=False, default=str)


def build_module_data_producer(user_id: int, username: str):
    """创建按连接运行的 SSE 数据生成器，仅推送发生变更的模块。

    Args:
        user_id: 已认证用户的 ID。
        username: 已认证用户的用户名。

    Returns:
        返回 ``(event_type, payload)`` 元组列表的无参可调用对象。
    """
    from src.apps.dashboard.modules import service as dashboard_service

    request = _build_stream_request(user_id, username)
    state: dict = {"config_id": None, "fingerprints": {}}

    def produce():
        """计算当前快照差异并返回新增、变更或移除的仪表盘模块。

        Returns:
            存在变更时返回包含事件元组的列表，否则返回空列表。
        """
        snapshot = dashboard_service.get_config_data(request)
        config_id = snapshot.get("configId")
        modules = snapshot.get("modules") or {}
        full = state["config_id"] != config_id
        if full:
            state["config_id"] = config_id
            state["fingerprints"] = {}
        changed = {}
        fingerprints = {}
        for module_id, data in modules.items():
            fp = _module_fingerprint(data)
            fingerprints[module_id] = fp
            if state["fingerprints"].get(module_id) != fp:
                changed[module_id] = data
        removed = [mid for mid in state["fingerprints"] if mid not in fingerprints]
        state["fingerprints"] = fingerprints
        if not changed and not removed and not full:
            return []
        return [(EVENT_MODULE_DATA, {"configId": config_id, "modules": changed, "removed": removed, "full": full})]

    return produce


class DashboardStreamSSEView(View):
    """Dashboard SSE 订阅端点。

    优先使用一次性 ``ws_ticket`` 查询参数认证，未提供票据时回退到中间件已校验的 JWT 身份。
    """

    def get(self, request: HttpRequest) -> HttpResponse:
        """建立用于推送仪表盘统计与模块数据的 SSE 流。

        Args:
            request: 传入的 HTTP 请求。

        Returns:
            SSE 流式响应、GRIP 事件流响应，或 HTTP 403/404 错误响应。
        """
        ticket = request.GET.get("ws_ticket", "")
        stream_user_id = None
        stream_username = ""
        if ticket:
            payload = consume_ws_ticket(
                ticket,
                expected_path=DASHBOARD_STREAM_PATH,
                expected_purpose=DASHBOARD_STREAM_PURPOSE,
            )
            if not payload:
                return HttpResponseForbidden("invalid ws_ticket")
            stream_user_id = payload.get("user_id")
            stream_username = str(payload.get("username") or "")
        elif not request.user_id:
            return HttpResponseForbidden("authentication required")
        else:
            from src.util.requestUtils import get_user_id_from_request, get_username_from_request
            stream_user_id = get_user_id_from_request(request)
            stream_username = str(get_username_from_request(request) or "")

        # 数据由 SSE 按连接与用户权限直接推送，前端无需再单独轮询 configs/<id>/data。
        if stream_user_id is not None and hasattr(request, "scope"):
            return streaming_sse_producer_response(
                DASHBOARD_STREAM_CHANNEL,
                build_module_data_producer(int(stream_user_id), stream_username),
            )

        if not supports_grip_response(request):
            return streaming_sse_response(DASHBOARD_STREAM_CHANNEL, request=request)

        try:
            import django_eventstream
        except ImportError:
            return HttpResponseNotFound("sse unavailable")

        return django_eventstream.views.events(request, channels=[DASHBOARD_STREAM_CHANNEL])
