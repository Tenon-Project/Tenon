"""内置 SSE 流路由注册、票据解析与事件脱敏的单元守门测试。"""

from django.urls import resolve
import asyncio


def test_builtin_sse_stream_routes_are_registered():
    """内置 SSE 流路径均注册到对应视图类。"""
    from src.apps.container_image.event_stream import ContainerImageTaskStreamSSEView
    from src.apps.dashboard.event_stream import DashboardStreamSSEView
    from src.apps.message.event_stream import MessageNotificationStreamSSEView
    from src.apps.node_manager.install.event_stream import NodeInstallTaskStreamSSEView
    from src.apps.screen.sse import ScreenStreamSSEView

    expected = {
        "/api/container-images/streams/tasks/sse": ContainerImageTaskStreamSSEView,
        "/api/dashboard/stream": DashboardStreamSSEView,
        "/api/messages/stream/sse": MessageNotificationStreamSSEView,
        "/api/nodes/installs/streams/tasks/sse": NodeInstallTaskStreamSSEView,
        "/api/screen/stream": ScreenStreamSSEView,
    }

    for path, view_class in expected.items():
        match = resolve(path)
        assert match.func.view_class is view_class


def test_dashboard_alarm_count_payload_uses_registered_cache_prefix(monkeypatch):
    """仪表盘告警计数聚合使用已登记的缓存前缀。"""
    import time

    from django.core.cache import cache

    from src.apps.dashboard.event_stream import _alarm_count_payload
    from src.util.cache_keys import CACHE_PREFIX_ALARM_TREND

    current_minute = 2_000_000
    monkeypatch.setattr(time, "time", lambda: current_minute * 60 + 1)

    for i in range(60):
        cache.delete(f"{CACHE_PREFIX_ALARM_TREND}{current_minute - i}")
    cache.set(f"{CACHE_PREFIX_ALARM_TREND}{current_minute}", 2, timeout=60)
    cache.set(f"{CACHE_PREFIX_ALARM_TREND}{current_minute - 1}", 3, timeout=60)

    assert _alarm_count_payload() == {"total": 5}


def test_native_sse_router_resolves_node_install_ticket(monkeypatch):
    """节点安装 SSE 路由按票据解析频道并校验节点访问权限。"""
    from Tenon.sse_asgi import NativeSSEHttpRouter
    from src.apps.node_manager.install.event_stream import (
        NODE_INSTALL_TASK_STREAM_CHANNEL,
        NODE_INSTALL_TASK_STREAM_PATH,
        NODE_INSTALL_TASK_STREAM_PURPOSE,
    )

    captured = {}

    def fake_consume_ws_ticket(ticket, *, expected_path, expected_purpose):
        """记录票据核验参数并返回固定身份。"""
        captured["ticket"] = ticket
        captured["expected_path"] = expected_path
        captured["expected_purpose"] = expected_purpose
        return {"user_id": 1}

    monkeypatch.setattr("src.util.ticketUtils.consume_ws_ticket", fake_consume_ws_ticket)
    router = NativeSSEHttpRouter(lambda scope, receive, send: None)

    from src.apps.node_manager.services.node_installer.installer_service import NodeInstallerService
    checked = []
    monkeypatch.setattr(NodeInstallerService, "require_node_access", lambda node, actor_id: checked.append((node, actor_id)))
    channel = asyncio.run(
        router._resolve_channel(
            NODE_INSTALL_TASK_STREAM_PATH,
            b"ws_ticket=node-install-ticket&node_uuid=123456781234123412341234567890ab",
        )
    )

    assert checked == [("123456781234123412341234567890ab", 1)]
    assert channel == NODE_INSTALL_TASK_STREAM_CHANNEL + "-123456781234123412341234567890ab"
    assert captured == {
        "ticket": "node-install-ticket",
        "expected_path": NODE_INSTALL_TASK_STREAM_PATH,
        "expected_purpose": NODE_INSTALL_TASK_STREAM_PURPOSE,
    }


def test_native_sse_router_resolves_screen_ticket(monkeypatch):
    """数据大屏 SSE 路由按票据解析到共享频道。"""
    from Tenon.sse_asgi import NativeSSEHttpRouter
    from src.apps.screen.sse import (
        SCREEN_STREAM_CHANNEL,
        SCREEN_STREAM_PATH,
        SCREEN_STREAM_PURPOSE,
    )

    captured = {}

    def fake_consume_ws_ticket(ticket, *, expected_path, expected_purpose):
        """记录票据核验参数并返回固定身份。"""
        captured["ticket"] = ticket
        captured["expected_path"] = expected_path
        captured["expected_purpose"] = expected_purpose
        return {"user_id": 1}

    monkeypatch.setattr("src.util.ticketUtils.consume_ws_ticket", fake_consume_ws_ticket)
    router = NativeSSEHttpRouter(lambda scope, receive, send: None)

    channel = asyncio.run(
        router._resolve_channel(
            SCREEN_STREAM_PATH,
            b"ws_ticket=screen-ticket",
        )
    )

    assert channel == SCREEN_STREAM_CHANNEL
    assert captured == {
        "ticket": "screen-ticket",
        "expected_path": SCREEN_STREAM_PATH,
        "expected_purpose": SCREEN_STREAM_PURPOSE,
    }


def test_native_sse_router_delegates_plugin_stream_to_django_eventstream():
    """插件 SSE 必须交由支持 Redis 多进程广播的 Django 视图处理。"""
    from Tenon.sse_asgi import NativeSSEHttpRouter
    from src.apps.plugin.core.realtime_stream_adapter import stream_sse_path

    stream_id = "plugin/sample-plugin/jobs/job-1/stdout"
    path = stream_sse_path("sample-plugin", stream_id)
    router = NativeSSEHttpRouter(lambda scope, receive, send: None)

    channel = asyncio.run(
        router._resolve_channel(path, b"ws_ticket=plugin-stream-ticket")
    )

    assert channel is None


def test_django_eventstream_uses_shared_redis_backend():
    """SSE 生产者与 Django 订阅进程必须通过同一个 Redis 广播。"""
    from django.conf import settings

    assert settings.EVENTSTREAM_REDIS["host"]
    assert settings.EVENTSTREAM_REDIS["port"] > 0


def test_plugin_sse_push_reaches_native_and_django_eventstream(monkeypatch):
    """插件 SSE 事件必须同时到达原生 ASGI 与 django-eventstream 后端。"""
    from django.core.cache import cache

    from src.apps.plugin.core.realtime_stream_adapter import (
        RealtimeStreamPortAdapter,
        stream_id_to_channels_group,
    )
    from src.apps.plugin.ports.command import ActorContext
    from src.apps.plugin.ports.realtime import StreamEvent, StreamSpec
    from src.util.sse_stream import _event_iterator

    RealtimeStreamPortAdapter.reset()
    cache.clear()
    django_events = []
    adapter = RealtimeStreamPortAdapter(
        eventstream_send=lambda channel, event, payload: django_events.append(
            (channel, event, payload)
        ),
    )
    stream_id = "plugin/sample-plugin/jobs/job-3/stdout"
    channel = stream_id_to_channels_group(stream_id)
    adapter.open_stream(
        "sample-plugin",
        StreamSpec(
            stream_id=stream_id,
            owner_actor_context=ActorContext(user_id=7),
            transport="sse",
        ),
    )
    iterator = _event_iterator(
        channel,
        heartbeat_seconds=30,
        poll_seconds=0.001,
    )
    assert next(iterator) == ": stream-open\n\n"

    adapter.push_event(
        "sample-plugin",
        stream_id,
        StreamEvent(
            seq=4,
            event_type="sample.log.chunk",
            data={"text": "step=4"},
            ts=123,
        ),
    )

    native_chunk = next(iterator)
    iterator.close()
    assert django_events[0][0] == channel
    assert django_events[0][1] == "message"
    assert django_events[0][2]["data"]["text"] == "step=4"
    assert "event: message" in native_chunk
    assert "sample.log.chunk" in native_chunk
    assert "step=4" in native_chunk


def test_node_install_task_event_redacts_sensitive_payload(monkeypatch):
    """节点安装任务事件中的密码与令牌等敏感字段被脱敏。"""
    from src.util.sse_stream import _event_iterator
    from src.apps.node_manager.install.event_stream import (
        NODE_INSTALL_TASK_STREAM_CHANNEL,
        NODE_INSTALL_TASK_STREAM_EVENT,
        publish_install_task_event,
    )

    sent = []
    monkeypatch.setattr(
        "django_eventstream.send_event",
        lambda channel, event, payload: sent.append((channel, event, payload)),
    )

    iterator = _event_iterator(
        NODE_INSTALL_TASK_STREAM_CHANNEL + "-123456781234123412341234567890ab",
        heartbeat_seconds=30,
        poll_seconds=0.001,
    )
    assert next(iterator) == ": stream-open\n\n"

    publish_install_task_event(
        "task-1",
        node_uuid="123456781234123412341234567890ab",
        status=2,
        log={"message": "connecting", "password": "super-secret"},
        data={"worker_task_id": "worker-1", "token": "node-token-secret"},
    )

    chunk = next(iterator)
    iterator.close()

    assert sent[0][0] == NODE_INSTALL_TASK_STREAM_CHANNEL + "-123456781234123412341234567890ab"
    assert sent[0][1] == NODE_INSTALL_TASK_STREAM_EVENT
    payload = sent[0][2]
    assert payload["task_id"] == "task-1"
    assert payload["log"]["password"] != "super-secret"
    assert payload["token"] != "node-token-secret"
    assert "super-secret" not in chunk
    assert "node-token-secret" not in chunk


def test_screen_push_publishes_neutral_refresh_marker(monkeypatch):
    """共享频道只承载刷新信号，业务数据由每连接的按用户生产者生成。"""
    from src.util.sse_stream import _event_iterator
    from src.apps.screen.sse import (
        SCREEN_STREAM_CHANNEL,
        SCREEN_STREAM_EVENT,
        SCREEN_STREAM_REFRESH_TYPE,
        push_screen_data,
    )

    sent = []
    monkeypatch.setattr(
        "django_eventstream.send_event",
        lambda channel, event, payload: sent.append((channel, event, payload)),
    )

    iterator = _event_iterator(
        SCREEN_STREAM_CHANNEL,
        heartbeat_seconds=30,
        poll_seconds=0.001,
    )
    assert next(iterator) == ": stream-open\n\n"

    assert push_screen_data() == 1

    chunk = next(iterator)
    iterator.close()

    assert sent[0][0] == SCREEN_STREAM_CHANNEL
    assert sent[0][1] == SCREEN_STREAM_EVENT
    assert sent[0][2]["type"] == SCREEN_STREAM_REFRESH_TYPE
    assert "_sse_event_id" in sent[0][2]
    assert "screen_update" in chunk
    assert SCREEN_STREAM_REFRESH_TYPE in chunk
    assert "total_count" not in chunk


def test_auth_middleware_allows_builtin_uuid_sse_routes_only_with_ws_ticket():
    """内置 UUID 流路由仅在携带 ws_ticket 的 GET 请求下放行。"""
    from src.middleware.AuthMiddleware import AuthMiddleware

    valid_paths = (
        "/api/nodes/system-maintenance/operations/72e3e361-924c-4937-9296-b4b849da1c8c/stream",
        "/api/nodes/system-logs/follows/72e3e361-924c-4937-9296-b4b849da1c8c/sse",
        "/api/cluster-maintenance-runs/72e3e361-924c-4937-9296-b4b849da1c8c/stream/sse",
    )
    for path in valid_paths:
        assert AuthMiddleware._is_builtin_stream_ticket_route(path, "GET", "ticket-123") is True
        assert AuthMiddleware._is_builtin_stream_ticket_route(path, "GET", "") is False
        assert AuthMiddleware._is_builtin_stream_ticket_route(path, "POST", "ticket-123") is False
    assert AuthMiddleware._is_builtin_stream_ticket_route(
        "/api/nodes/system-maintenance/operations/not-a-uuid/stream", "GET", "ticket-123"
    ) is False


def test_drf_exception_handler_maps_gateway_rpc_error_instead_of_500():
    """网关 RPC 错误映射为语义化状态码而非统一 500。"""
    from src.apps.core.realtime.gateway_client import GatewayRpcError
    from src.util.drfExceptionHandler import exception_handler

    safe_flag_resp = exception_handler(
        GatewayRpcError("PERMISSION_DENIED", "Operation disabled by safe flag: package_inventory_collect", grpc_code=7),
        {},
    )
    assert safe_flag_resp.status_code == 403
    assert safe_flag_resp.data["code"] == "NODE_SAFE_FLAG_DISABLED"
    assert "package_inventory_collect" in str(safe_flag_resp.data["message"])

    offline_resp = exception_handler(
        GatewayRpcError("NODE_OFFLINE", "node offline", grpc_code=14),
        {},
    )
    assert offline_resp.status_code == 503
    assert offline_resp.data["code"] == "NODE_OFFLINE"

    timeout_resp = exception_handler(
        GatewayRpcError("RPC_TIMEOUT", "deadline exceeded", grpc_code=4),
        {},
    )
    assert timeout_resp.status_code == 504
