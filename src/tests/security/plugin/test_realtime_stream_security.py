"""RealtimeStreamPort 的安全边界测试。

每个用例守护一条安全边界：

- 无权限订阅被拒绝
- ws_ticket 不可重放（一次性核销）
- 绑定到流 A 的 ws_ticket 不能用于流 B（路径绑定）
- 未认证订阅者被中间件拒绝
- push_event 需要 plugin.realtime.publish 权限
- stream_id 必须位于 ``plugin/<plugin_id>/`` 命名空间内
"""
from __future__ import annotations

import asyncio


def _run_async(coro):
    """在新事件循环中同步驱动协程。"""
    return asyncio.new_event_loop().run_until_complete(coro)


import pytest
from django.core.cache import cache

from src.plugin_sdk import PluginService
from src.plugin_sdk.testing import FakeHost
from src.apps.plugin.core.realtime_stream_adapter import (
    RealtimeStreamPortAdapter,
    WS_PURPOSE,
    stream_ws_path,
)
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.realtime import (
    StreamAccessDenied,
    StreamSpec,
    StreamEvent,
)
from src.util.ticketUtils import consume_ws_ticket


class _FakeChannelsAdapter:
    """记录分组广播调用的假 Channels 适配器。"""

    def __init__(self):
        """初始化广播调用记录列表。"""
        self.calls: list[tuple[str, dict]] = []

    def send_to_group_sync(self, group_name: str, event: dict) -> None:
        """同步记录一次分组广播。"""
        self.calls.append((group_name, dict(event)))

    async def send_to_group(self, group_name: str, event: dict) -> None:  # pragma: no cover
        """异步记录一次分组广播。"""
        self.calls.append((group_name, dict(event)))


class _ConcretePlugin(PluginService):
    """可实例化的最小插件服务实现。"""

    def on_load(self):
        """加载时无需初始化。"""
        pass


def _ctx(permissions):
    """构造带指定权限的假宿主插件上下文。"""
    return FakeHost(plugin_id='sample-plugin').grant(*permissions).context()


def _plugin(permissions):
    """构造绑定指定权限上下文的插件实例。"""
    p = _ConcretePlugin()
    p.plugin_id = 'sample-plugin'
    p.set_context(_ctx(permissions))
    return p


@pytest.fixture(autouse=True)
def reset_adapter():
    """用例前后重置适配器单例并清空缓存。"""
    RealtimeStreamPortAdapter.reset()
    cache.clear()
    yield
    RealtimeStreamPortAdapter.reset()
    cache.clear()


@pytest.fixture
def fake_channels():
    """提供假 Channels 适配器。"""
    return _FakeChannelsAdapter()


@pytest.fixture
def adapter(fake_channels):
    """构造被测实时流适配器，注入假通道与短票据 TTL。"""
    return RealtimeStreamPortAdapter(channels_adapter=fake_channels, ticket_ttl=30)


def _owner(user_id: int = 7) -> ActorContext:
    """构造流所有者的执行者上下文。"""
    return ActorContext(user_id=user_id)


def _open_stream(adapter, local="job-stdout/abc", owner_user_id: int = 7):
    """打开一条本插件命名空间内的流并返回 stream_id。"""
    spec = StreamSpec(
        stream_id=f"plugin/sample-plugin/{local}",
        owner_actor_context=_owner(owner_user_id),
        transport="ws",
    )
    adapter.open_stream("sample-plugin", spec)
    return spec.stream_id


# 票据安全


@pytest.mark.security
@pytest.mark.django_db
class TestSubscriptionTicketSecurity:
    """订阅票据的归属、一次性、路径与用途绑定测试。"""

    def test_subscribe_cross_tenant_stream_rejected(self, adapter):
        """非流所有者且非超管时不能订阅。"""
        stream_id = _open_stream(adapter, owner_user_id=7)
        attacker = ActorContext(user_id=99)
        with pytest.raises(StreamAccessDenied):
            adapter.issue_subscription_ticket("sample-plugin", stream_id, attacker)

    def test_ticket_can_be_issued_from_another_process(self, adapter, fake_channels):
        """Worker 打开的流必须能被 Django 进程从共享注册表签票。"""
        stream_id = _open_stream(adapter, owner_user_id=7)

        RealtimeStreamPortAdapter.reset()
        django_process_adapter = RealtimeStreamPortAdapter(
            channels_adapter=fake_channels,
            ticket_ttl=30,
        )

        ticket = django_process_adapter.issue_subscription_ticket(
            "sample-plugin",
            stream_id,
            _owner(7),
        )

        assert ticket.url.startswith("/api/plugins/sample-plugin/streams/")

    def test_superuser_can_subscribe_any_stream(self, adapter):
        """超管可订阅任意流，保留运维排查通道。"""
        stream_id = _open_stream(adapter, owner_user_id=7)
        admin = ActorContext(user_id=2, is_superuser=True)
        ticket = adapter.issue_subscription_ticket("sample-plugin", stream_id, admin)
        assert "ws_ticket=" in ticket.url

    def test_ws_ticket_single_use(self, adapter):
        """同一张票据不能核销两次。"""
        stream_id = _open_stream(adapter)
        ticket_url = adapter.issue_subscription_ticket(
            "sample-plugin", stream_id, _owner()
        ).url
        ws_ticket_value = ticket_url.split("ws_ticket=", 1)[1]
        expected_path = stream_ws_path("sample-plugin", stream_id)

        payload1 = consume_ws_ticket(
            ws_ticket_value, expected_path=expected_path, expected_purpose=WS_PURPOSE,
        )
        payload2 = consume_ws_ticket(
            ws_ticket_value, expected_path=expected_path, expected_purpose=WS_PURPOSE,
        )

        assert payload1 is not None
        assert payload2 is None

    def test_ws_ticket_path_bound(self, adapter):
        """绑定流 A 的票据不能用于流 B 的路径。"""
        stream_a = _open_stream(adapter, local="job-stdout/a")
        _open_stream(adapter, local="job-stdout/b")

        ticket_url = adapter.issue_subscription_ticket(
            "sample-plugin", stream_a, _owner()
        ).url
        ws_ticket_value = ticket_url.split("ws_ticket=", 1)[1]

        wrong_path = stream_ws_path(
            "sample-plugin", "plugin/sample-plugin/job-stdout/b"
        )
        payload = consume_ws_ticket(
            ws_ticket_value,
            expected_path=wrong_path,
            expected_purpose=WS_PURPOSE,
        )
        assert payload is None

    def test_ws_ticket_purpose_bound(self, adapter):
        """为 WebSocket 签发的票据不能用于 SSE 用途。"""
        stream_id = _open_stream(adapter)
        ticket_url = adapter.issue_subscription_ticket(
            "sample-plugin", stream_id, _owner()
        ).url
        ws_ticket_value = ticket_url.split("ws_ticket=", 1)[1]
        expected_path = stream_ws_path("sample-plugin", stream_id)

        payload = consume_ws_ticket(
            ws_ticket_value,
            expected_path=expected_path,
            expected_purpose="plugin_stream_sse",
        )
        assert payload is None

    def test_unauthenticated_subscriber_rejected_by_middleware(self, adapter):
        """无票据无 token 时 JWT 中间件以 4001 关闭连接。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        stream_id = _open_stream(adapter)
        path = stream_ws_path("sample-plugin", stream_id)

        async def inner(scope, receive, send):  # pragma: no cover - should not run
            """不应被执行；执行即说明认证被绕过。"""
            sent.append({"reached_inner": True})

        sent: list = []

        async def send(message):
            """累积中间件发出的消息。"""
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)
        _run_async(
            middleware({"path": path, "query_string": b""}, lambda: None, send)
        )

        assert sent == [{"type": "websocket.close", "code": 4001}]

    def test_ws_ticket_cannot_replay_path_from_another_stream(self, adapter):
        """票据绑定路径与请求路径不一致时在中间件被拒绝。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.ticketUtils import issue_ws_ticket

        stream_a = _open_stream(adapter, local="job-stdout/a")
        _open_stream(adapter, local="job-stdout/b")

        path_a = stream_ws_path("sample-plugin", stream_a)
        ticket = issue_ws_ticket(
            payload={"user_id": 7, "username": "u", "is_node": False},
            purpose=WS_PURPOSE,
            path=path_a,
        )

        sent: list = []

        async def inner(scope, receive, send):  # pragma: no cover
            """不应被执行；执行即说明认证被绕过。"""
            sent.append({"reached": True})

        async def send(message):
            """累积中间件发出的消息。"""
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)
        path_b = stream_ws_path(
            "sample-plugin", "plugin/sample-plugin/job-stdout/b"
        )
        _run_async(
            middleware(
                {"path": path_b, "query_string": f"ws_ticket={ticket}".encode()},
                lambda: None,
                send,
            )
        )

        assert sent == [{"type": "websocket.close", "code": 4001}]


# 权限边界


@pytest.mark.security
@pytest.mark.django_db
class TestStreamPermissionBoundary:
    """实时流各操作所需的插件权限校验。"""

    def test_open_stream_requires_realtime_publish(self):
        """缺少发布权限时打开流被拒绝。"""
        plugin = _plugin([])
        with pytest.raises(PermissionError):
            plugin.host_open_realtime_stream(
                "job/1", owner_actor_context=_owner(),
            )

    def test_push_event_requires_permission(self):
        """缺少发布权限时推送事件被拒绝。"""
        plugin = _plugin([])
        with pytest.raises(PermissionError):
            plugin.host_push_realtime_event("job/1", "x", {})

    def test_close_requires_permission(self):
        """缺少发布权限时关闭流被拒绝。"""
        plugin = _plugin([])
        with pytest.raises(PermissionError):
            plugin.host_close_realtime_stream("job/1")

    def test_issue_ticket_requires_permission(self):
        """缺少发布权限时签发订阅票据被拒绝。"""
        plugin = _plugin([])
        with pytest.raises(PermissionError):
            plugin.host_issue_stream_subscription_ticket("job/1", _owner())

    def test_owner_mapping_is_validated_and_coerced_at_open(self):
        """打开流时校验并规范化所有者映射。"""
        plugin = _plugin(["plugin.realtime.publish"])
        handle = plugin.host_open_realtime_stream(
            "job/1",
            owner_actor_context={"user_id": 7, "is_superuser": False},
        )
        assert handle.stream_id == "plugin/sample-plugin/job/1"

    def test_invalid_owner_mapping_is_rejected_at_open(self):
        """非法所有者映射在打开流时被拒绝。"""
        plugin = _plugin(["plugin.realtime.publish"])
        with pytest.raises((TypeError, ValueError), match="user_id"):
            plugin.host_open_realtime_stream(
                "job/1", owner_actor_context={"user_id": 0},
            )

    @pytest.mark.parametrize('shared', ['false', 'true', 0, 1, None])
    def test_sdk_rejects_non_boolean_shared_subscription_scope(self, shared: object) -> None:
        """错误类型不能被转换为放宽订阅范围的共享标记。"""
        plugin = _plugin(['plugin.realtime.publish'])
        with pytest.raises(ValueError, match='shared'):
            plugin.host_open_realtime_stream('job/1', owner_actor_context=_owner(), shared=shared)


# 命名空间边界


@pytest.mark.security
class TestStreamNamespaceBoundary:
    """流 id 命名空间隔离与路径穿越防护。"""

    def test_stream_id_must_match_plugin_namespace(self, adapter):
        """适配器拒绝跨插件命名空间的打开、推送与关闭。"""
        cross_namespace_spec = StreamSpec(
            stream_id="plugin/another-plugin/x",
            owner_actor_context=_owner(),
            transport="ws",
        )
        with pytest.raises(ValueError, match="plugin/sample-plugin/"):
            adapter.open_stream("sample-plugin", cross_namespace_spec)

    def test_base_plugin_cannot_traverse_namespace(self):
        """流 id 中的路径穿越被拒绝。"""
        plugin = _plugin(["plugin.realtime.publish"])
        with pytest.raises(ValueError, match="路径穿越"):
            plugin.host_open_realtime_stream(
                "../other/job/1", owner_actor_context=_owner(),
            )

    def test_close_cross_plugin_rejected(self, adapter):
        """插件 A 不能关闭插件 B 注册的流，且原流保持存活。"""
        spec = StreamSpec(
            stream_id="plugin/owner-plugin/job/1",
            owner_actor_context=_owner(),
            transport="ws",
        )
        adapter.open_stream("owner-plugin", spec)
        with pytest.raises((StreamAccessDenied, ValueError)):
            adapter.close_stream("attacker-plugin", spec.stream_id)
        assert adapter._registered(spec.stream_id)

    def test_push_cross_plugin_rejected(self, adapter):
        """向其他插件的流推送事件被拒绝。"""
        spec = StreamSpec(
            stream_id="plugin/owner-plugin/job/1",
            owner_actor_context=_owner(),
            transport="ws",
        )
        adapter.open_stream("owner-plugin", spec)
        with pytest.raises(ValueError, match="plugin/attacker/"):
            adapter.push_event(
                "attacker",
                spec.stream_id,
                StreamEvent(seq=0, event_type="x", data={}, ts=1),
            )


# 泄漏边界


@pytest.mark.security
class TestStreamLeakBoundary:
    """事件载荷不得出现在日志中。"""

    def test_event_data_not_logged_verbatim(self, adapter, fake_channels, caplog):
        """日志记录中不含敏感载荷原文。"""
        secret = "secret-token-DO-NOT-LEAK-xyz"
        stream_id = _open_stream(adapter)
        adapter.push_event(
            "sample-plugin",
            stream_id,
            StreamEvent(
                seq=0,
                event_type="job.stdout",
                data={"line": secret},
                ts=1,
            ),
        )
        for record in caplog.records:
            assert secret not in record.getMessage()
