"""实时流端口的单元测试。

验证以下契约：

- 分块经 channels_adapter 按 FIFO 顺序投递；
- 关闭时先发终止事件再注销注册表；
- 打开时拒绝 ``plugin/<plugin_id>/`` 命名空间之外的流 ID；
- 订阅票据 URL 内嵌 ws_ticket 与有效期。
"""
from __future__ import annotations

import time
import uuid
from unittest.mock import MagicMock, patch

import pytest
from django.core.cache import cache

from src.apps.plugin.core.realtime_stream_adapter import (
    RealtimeStreamPortAdapter,
    SSE_PURPOSE,
    TERMINAL_EVENT_TYPE,
    WS_PURPOSE,
    stream_id_to_channels_group,
    stream_sse_path,
    stream_ws_path,
)
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.realtime import (
    StreamAccessDenied,
    StreamEvent,
    StreamHandle,
    StreamNotFound,
    StreamSpec,
    StreamSubscriptionTicket,
)


class _FakeChannelsAdapter:
    """记录每一次分组发送，便于用例断言顺序与内容。"""

    def __init__(self):
        """初始化调用记录列表。"""
        self.calls: list[tuple[str, dict]] = []

    def send_to_group_sync(self, group_name: str, event: dict) -> None:
        """同步记录一次分组发送。"""
        self.calls.append((group_name, dict(event)))

    async def send_to_group(self, group_name: str, event: dict) -> None:  # pragma: no cover
        """异步记录一次分组发送。"""
        self.calls.append((group_name, dict(event)))


@pytest.fixture
def fake_channels():
    """提供一个干净的假 channels 适配器。"""
    return _FakeChannelsAdapter()


@pytest.fixture
def fake_eventstream_calls():
    """提供一个空的 eventstream 调用记录列表。"""
    return []


@pytest.fixture
def fake_eventstream(fake_eventstream_calls):
    """提供一个记录 eventstream 发送调用的替身函数。"""
    def _send(channel, event_type, data):
        """记录一次 eventstream 发送调用。"""
        fake_eventstream_calls.append((channel, event_type, dict(data)))
    return _send


@pytest.fixture(autouse=True)
def reset_adapter():
    """在用例前后重置适配器单例与注册表缓存，避免用例间串扰。"""
    RealtimeStreamPortAdapter.reset()
    yield
    instance = RealtimeStreamPortAdapter._instance
    if instance is not None:
        for stream_id in tuple(instance._registry):
            cache.delete(instance._registry_cache_key(stream_id))
    RealtimeStreamPortAdapter.reset()


@pytest.fixture
def adapter(fake_channels, fake_eventstream):
    """构造接入假 channels 与 eventstream 的实时流端口适配器。"""
    return RealtimeStreamPortAdapter(
        channels_adapter=fake_channels,
        eventstream_send=fake_eventstream,
        ticket_ttl=30,
    )


def _owner(user_id: int = 7, is_superuser: bool = False) -> ActorContext:
    """构造一个操作者上下文，用于标识流的归属者。"""
    return ActorContext(user_id=user_id, is_superuser=is_superuser)


def _spec(
    plugin_id: str = "sample-plugin",
    local: str | None = None,
    transport: str = "ws",
    user_id: int = 7,
    shared: bool = False,
) -> StreamSpec:
    """构造一份字段完整的流规格声明。"""
    safe_local = local or f"job-stdout/{uuid.uuid4()}"
    return StreamSpec(
        stream_id=f"plugin/{plugin_id}/{safe_local}",
        owner_actor_context=_owner(user_id=user_id),
        transport=transport,
        metadata=(("job_id", "abc-123"),),
        shared=shared,
    )


class TestRealtimeStreamPortAdapterContract:
    """实时流端口适配器的核心契约。"""

    def test_open_returns_handle_with_opened_at(self, adapter):
        """验证打开流返回带开启时间戳的句柄。"""
        spec = _spec()
        before = int(time.time())
        handle = adapter.open_stream("sample-plugin", spec)
        after = int(time.time())

        assert isinstance(handle, StreamHandle)
        assert handle.stream_id == spec.stream_id
        assert before <= handle.opened_at <= after

    def test_open_validates_stream_id_prefix(self, adapter):
        """验证插件命名空间之外的流 ID 被拒绝。"""
        bad_spec = StreamSpec(
            stream_id="other-plugin/x",
            owner_actor_context=_owner(),
            transport="ws",
        )
        with pytest.raises(ValueError, match=r"plugin/sample-plugin/"):
            adapter.open_stream("sample-plugin", bad_spec)

        wrong_namespace = StreamSpec(
            stream_id="plugin/attacker/x",
            owner_actor_context=_owner(),
            transport="ws",
        )
        with pytest.raises(ValueError, match=r"plugin/sample-plugin/"):
            adapter.open_stream("sample-plugin", wrong_namespace)

    def test_open_rejects_duplicate(self, adapter):
        """验证重复打开同一流 ID 被拒绝。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        with pytest.raises(ValueError, match="流已存在"):
            adapter.open_stream("sample-plugin", spec)

    def test_stream_chunks_arrive_in_order(self, adapter, fake_channels):
        """验证推送的事件经 channels_adapter 按 FIFO 顺序投递。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)

        for seq in range(5):
            adapter.push_event(
                "sample-plugin",
                spec.stream_id,
                StreamEvent(
                    seq=seq,
                    event_type="job.stdout",
                    data={"line": f"line {seq}"},
                    ts=1700000000 + seq,
                ),
            )

        assert len(fake_channels.calls) == 5
        expected_group = stream_id_to_channels_group(spec.stream_id)
        for index, (group, event) in enumerate(fake_channels.calls):
            assert group == expected_group
            assert event["type"] == "plugin.stream.event"
            payload = event["payload"]
            assert payload["seq"] == index
            assert payload["event_type"] == "job.stdout"
            assert payload["data"] == {"line": f"line {index}"}
            assert payload["stream_id"] == spec.stream_id

    def test_push_event_unknown_stream_raises(self, adapter):
        """验证向未打开的流推送事件抛出 StreamNotFound。"""
        with pytest.raises(StreamNotFound):
            adapter.push_event(
                "sample-plugin",
                "plugin/sample-plugin/missing",
                StreamEvent(seq=0, event_type="x", data={}, ts=1),
            )

    def test_push_event_namespace_mismatch_rejected(self, adapter):
        """验证用其他插件身份推送本插件的流被拒绝。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        with pytest.raises(ValueError, match="plugin/other/"):
            adapter.push_event(
                "other",
                spec.stream_id,
                StreamEvent(seq=0, event_type="x", data={}, ts=1),
            )

    def test_close_emits_terminal_event(self, adapter, fake_channels):
        """验证关闭流时先发出终止事件再从注册表注销。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        adapter.push_event(
            "sample-plugin",
            spec.stream_id,
            StreamEvent(seq=0, event_type="job.stdout", data={"line": "hi"}, ts=1),
        )

        adapter.close_stream("sample-plugin", spec.stream_id)

        terminal_call = fake_channels.calls[-1]
        assert terminal_call[0] == stream_id_to_channels_group(spec.stream_id)
        assert terminal_call[1]["type"] == "plugin.stream.event"
        assert terminal_call[1]["payload"]["event_type"] == TERMINAL_EVENT_TYPE
        assert terminal_call[1]["payload"]["data"]["reason"] == "closed_by_owner"

        assert not adapter._registered(spec.stream_id)

    def test_close_idempotent(self, adapter):
        """验证关闭不存在的流是幂等空操作。"""
        adapter.close_stream("sample-plugin", "plugin/sample-plugin/missing")

    def test_sse_transport_uses_eventstream_sender(
        self, adapter, fake_eventstream_calls, fake_channels,
    ):
        """验证 SSE 传输走 eventstream 发送器而非 channels 分组。"""
        spec = _spec(local="logs/sse", transport="sse")
        adapter.open_stream("sample-plugin", spec)
        adapter.push_event(
            "sample-plugin",
            spec.stream_id,
            StreamEvent(seq=0, event_type="job.log", data={"line": "x"}, ts=1),
        )

        assert len(fake_eventstream_calls) == 1
        channel, event_type, payload = fake_eventstream_calls[0]
        assert channel == stream_id_to_channels_group(spec.stream_id)
        assert event_type == "message"
        assert payload["stream_id"] == spec.stream_id
        assert payload["seq"] == 0
        assert payload["event_type"] == "job.log"
        assert payload["ts"] == 1
        assert payload["data"] == {"line": "x"}
        assert payload["_sse_event_id"]
        assert fake_channels.calls == []


class TestSubscriptionTicket:
    """订阅票据的签发与 URL 绑定。"""

    def test_issue_ticket_returns_url_with_expiry(self, adapter, settings):
        """验证票据 URL 内嵌与路径绑定的 ws_ticket 并上报过期时间。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        ticket = adapter.issue_subscription_ticket(
            "sample-plugin",
            spec.stream_id,
            _owner(),
        )

        assert isinstance(ticket, StreamSubscriptionTicket)
        expected_path = stream_ws_path("sample-plugin", spec.stream_id)
        assert ticket.url.startswith(expected_path + "?ws_ticket=")
        assert ticket.expires_at > int(time.time())

    def test_issue_ticket_for_sse_transport_uses_sse_url(self, adapter):
        """验证 SSE 传输的票据使用 SSE 订阅路径。"""
        spec = _spec(local="logs/sse", transport="sse")
        adapter.open_stream("sample-plugin", spec)
        ticket = adapter.issue_subscription_ticket(
            "sample-plugin",
            spec.stream_id,
            _owner(),
        )
        assert ticket.url.startswith(
            stream_sse_path("sample-plugin", spec.stream_id) + "?ws_ticket="
        )

    def test_issue_ticket_requires_actor_context(self, adapter):
        """验证签发票据必须提供类型化的操作者上下文。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        with pytest.raises(ValueError, match="ActorContext"):
            adapter.issue_subscription_ticket(
                "sample-plugin",
                spec.stream_id,
                requester={"user_id": 1},
            )


class TestSharedStreamPolicy:
    """shared 流的订阅策略：宿主信任插件前置授权，跨租户归属仍强制。"""

    def test_shared_stream_allows_non_owner_requester(self, adapter):
        """shared=True 时非 owner、非超管的请求者可以签票（插件已前置授权）。"""
        spec = _spec(shared=True)
        adapter.open_stream("sample-plugin", spec)
        ticket = adapter.issue_subscription_ticket(
            "sample-plugin",
            spec.stream_id,
            ActorContext(user_id=42),
        )
        assert "ws_ticket=" in ticket.url

    def test_non_shared_stream_still_owner_only(self, adapter):
        """默认 shared=False 保持 owner-only 语义。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        with pytest.raises(StreamAccessDenied):
            adapter.issue_subscription_ticket(
                "sample-plugin",
                spec.stream_id,
                ActorContext(user_id=42),
            )

    def test_shared_stream_cross_tenant_still_rejected(self, adapter):
        """shared 只放宽订阅方，不放宽流归属：其他插件连命名空间都进不来。"""
        spec = _spec(shared=True)
        adapter.open_stream("sample-plugin", spec)
        with pytest.raises(ValueError, match="stream_id 必须以"):
            adapter.issue_subscription_ticket(
                "other-plugin",
                spec.stream_id,
                ActorContext(user_id=7),
            )

    def test_shared_flag_round_trips_through_shared_registry(self, adapter):
        """shared 标记经共享注册表（缓存）传递到另一个进程。"""
        spec = _spec(shared=True)
        adapter.open_stream("sample-plugin", spec)

        RealtimeStreamPortAdapter.reset()
        second_process_adapter = RealtimeStreamPortAdapter(
            channels_adapter=_FakeChannelsAdapter(),
            ticket_ttl=30,
        )
        ticket = second_process_adapter.issue_subscription_ticket(
            "sample-plugin",
            spec.stream_id,
            ActorContext(user_id=42),
        )
        assert "ws_ticket=" in ticket.url

    def test_legacy_cache_payload_defaults_to_owner_only(self, adapter):
        """旧格式缓存条目（无 shared 字段）必须按 owner-only 处理。"""
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        key = adapter._registry_cache_key(spec.stream_id)
        payload = dict(adapter._entry_payload(adapter._require_owned("sample-plugin", spec.stream_id)))
        payload.pop("shared", None)
        cache.set(key, payload, timeout=60)

        RealtimeStreamPortAdapter.reset()
        second_process_adapter = RealtimeStreamPortAdapter(
            channels_adapter=_FakeChannelsAdapter(),
            ticket_ttl=30,
        )
        with pytest.raises(StreamAccessDenied):
            second_process_adapter.issue_subscription_ticket(
                "sample-plugin",
                spec.stream_id,
                ActorContext(user_id=42),
            )


class TestDtoValidation:
    """流相关 DTO 的类型与取值校验。"""

    @pytest.mark.parametrize('shared', ['false', '0', 0, 1, None, [], {}])
    def test_malformed_cached_shared_flag_cannot_relax_subscription_scope(self, adapter, shared: object) -> None:
        """畸形缓存不能将私有流提升为共享流。"""
        spec = _spec()
        adapter.open_stream('sample-plugin', spec)
        entry = adapter._require_owned('sample-plugin', spec.stream_id)
        payload = dict(adapter._entry_payload(entry))
        payload['shared'] = shared
        assert adapter._entry_from_payload(payload) is None
        cache.set(adapter._registry_cache_key(spec.stream_id), payload, timeout=60)
        RealtimeStreamPortAdapter.reset()
        another_process = RealtimeStreamPortAdapter(channels_adapter=_FakeChannelsAdapter(), ticket_ttl=30)
        with pytest.raises(StreamNotFound):
            another_process.issue_subscription_ticket('sample-plugin', spec.stream_id, ActorContext(user_id=42))

    def test_stream_spec_requires_actor_context(self):
        """验证流规格必须提供操作者上下文。"""
        with pytest.raises(ValueError, match="ActorContext"):
            StreamSpec(stream_id="plugin/x/y", owner_actor_context=None, transport="ws")

    def test_stream_spec_shared_must_be_bool(self):
        """验证 shared 标记只接受布尔值。"""
        with pytest.raises(ValueError, match="shared"):
            StreamSpec(
                stream_id="plugin/x/y",
                owner_actor_context=_owner(),
                shared="yes",  # type: ignore[arg-type]
            )

    def test_stream_spec_rejects_unknown_transport(self):
        """验证未知的传输类型被拒绝。"""
        with pytest.raises(ValueError, match="transport"):
            StreamSpec(
                stream_id="plugin/x/y",
                owner_actor_context=_owner(),
                transport="http",  # type: ignore[arg-type]
            )

    def test_stream_event_seq_must_be_non_negative(self):
        """验证事件序号不能为负数。"""
        with pytest.raises(ValueError, match="seq"):
            StreamEvent(seq=-1, event_type="x", data={}, ts=1)

    def test_stream_event_data_must_be_dict(self):
        """验证事件数据必须是字典。"""
        with pytest.raises(ValueError, match="data"):
            StreamEvent(seq=0, event_type="x", data="not a dict", ts=1)  # type: ignore[arg-type]

    def test_stream_handle_opened_at_must_be_non_negative(self):
        """验证句柄的开启时间不能为负数。"""
        with pytest.raises(ValueError, match="opened_at"):
            StreamHandle(stream_id="plugin/x/y", opened_at=-1)


class TestChannelsGroupSanitization:
    """流 ID 到 channels 分组名的清洗规则。"""

    def test_slashes_become_dots(self):
        """验证斜杠被替换为点号。"""
        assert stream_id_to_channels_group("plugin/a/b/c") == "plugin.a.b.c"

    def test_invalid_chars_become_underscore(self):
        """验证非法字符被替换为下划线。"""
        assert stream_id_to_channels_group("plugin/a/b@c") == "plugin.a.b_c"

    def test_alnum_dot_hyphen_underscore_preserved(self):
        """验证字母数字、点号、连字符与下划线原样保留。"""
        assert (
            stream_id_to_channels_group("plugin/a/b-c_d.e")
            == "plugin.a.b-c_d.e"
        )
