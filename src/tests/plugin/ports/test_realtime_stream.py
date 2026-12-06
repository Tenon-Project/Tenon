"""RealtimeStreamPort unit tests.

Verify:
- chunks delivered in FIFO order via channels_adapter
- close emits terminal event then unregisters
- open rejects stream IDs outside ``plugin/<plugin_id>/`` namespace
- subscription ticket URL embeds ws_ticket and TTL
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
    """Records every group send so tests can assert ordering and content."""

    def __init__(self):
        self.calls: list[tuple[str, dict]] = []

    def send_to_group_sync(self, group_name: str, event: dict) -> None:
        self.calls.append((group_name, dict(event)))

    async def send_to_group(self, group_name: str, event: dict) -> None:  # pragma: no cover
        self.calls.append((group_name, dict(event)))


@pytest.fixture
def fake_channels():
    return _FakeChannelsAdapter()


@pytest.fixture
def fake_eventstream_calls():
    return []


@pytest.fixture
def fake_eventstream(fake_eventstream_calls):
    def _send(channel, event_type, data):
        fake_eventstream_calls.append((channel, event_type, dict(data)))
    return _send


@pytest.fixture(autouse=True)
def reset_adapter():
    RealtimeStreamPortAdapter.reset()
    yield
    instance = RealtimeStreamPortAdapter._instance
    if instance is not None:
        for stream_id in tuple(instance._registry):
            cache.delete(instance._registry_cache_key(stream_id))
    RealtimeStreamPortAdapter.reset()


@pytest.fixture
def adapter(fake_channels, fake_eventstream):
    return RealtimeStreamPortAdapter(
        channels_adapter=fake_channels,
        eventstream_send=fake_eventstream,
        ticket_ttl=30,
    )


def _owner(user_id: int = 7, is_superuser: bool = False) -> ActorContext:
    return ActorContext(user_id=user_id, is_superuser=is_superuser)


def _spec(
    plugin_id: str = "sample-plugin",
    local: str | None = None,
    transport: str = "ws",
    user_id: int = 7,
    shared: bool = False,
) -> StreamSpec:
    safe_local = local or f"job-stdout/{uuid.uuid4()}"
    return StreamSpec(
        stream_id=f"plugin/{plugin_id}/{safe_local}",
        owner_actor_context=_owner(user_id=user_id),
        transport=transport,
        metadata=(("job_id", "abc-123"),),
        shared=shared,
    )


class TestRealtimeStreamPortAdapterContract:
    def test_open_returns_handle_with_opened_at(self, adapter):
        spec = _spec()
        before = int(time.time())
        handle = adapter.open_stream("sample-plugin", spec)
        after = int(time.time())

        assert isinstance(handle, StreamHandle)
        assert handle.stream_id == spec.stream_id
        assert before <= handle.opened_at <= after

    def test_open_validates_stream_id_prefix(self, adapter):
        """Stream ID outside plugin namespace must be rejected."""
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
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        with pytest.raises(ValueError, match="流已存在"):
            adapter.open_stream("sample-plugin", spec)

    def test_stream_chunks_arrive_in_order(self, adapter, fake_channels):
        """Pushed events forward via channels_adapter in FIFO order."""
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
        with pytest.raises(StreamNotFound):
            adapter.push_event(
                "sample-plugin",
                "plugin/sample-plugin/missing",
                StreamEvent(seq=0, event_type="x", data={}, ts=1),
            )

    def test_push_event_namespace_mismatch_rejected(self, adapter):
        spec = _spec()
        adapter.open_stream("sample-plugin", spec)
        with pytest.raises(ValueError, match="plugin/other/"):
            adapter.push_event(
                "other",
                spec.stream_id,
                StreamEvent(seq=0, event_type="x", data={}, ts=1),
            )

    def test_close_emits_terminal_event(self, adapter, fake_channels):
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
        adapter.close_stream("sample-plugin", "plugin/sample-plugin/missing")

    def test_sse_transport_uses_eventstream_sender(
        self, adapter, fake_eventstream_calls, fake_channels,
    ):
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
    def test_issue_ticket_returns_url_with_expiry(self, adapter, settings):
        """Ticket URL embeds path-bound ws_ticket and reports expires_at."""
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
        with pytest.raises(ValueError, match="ActorContext"):
            StreamSpec(stream_id="plugin/x/y", owner_actor_context=None, transport="ws")

    def test_stream_spec_shared_must_be_bool(self):
        with pytest.raises(ValueError, match="shared"):
            StreamSpec(
                stream_id="plugin/x/y",
                owner_actor_context=_owner(),
                shared="yes",  # type: ignore[arg-type]
            )

    def test_stream_spec_rejects_unknown_transport(self):
        with pytest.raises(ValueError, match="transport"):
            StreamSpec(
                stream_id="plugin/x/y",
                owner_actor_context=_owner(),
                transport="http",  # type: ignore[arg-type]
            )

    def test_stream_event_seq_must_be_non_negative(self):
        with pytest.raises(ValueError, match="seq"):
            StreamEvent(seq=-1, event_type="x", data={}, ts=1)

    def test_stream_event_data_must_be_dict(self):
        with pytest.raises(ValueError, match="data"):
            StreamEvent(seq=0, event_type="x", data="not a dict", ts=1)  # type: ignore[arg-type]

    def test_stream_handle_opened_at_must_be_non_negative(self):
        with pytest.raises(ValueError, match="opened_at"):
            StreamHandle(stream_id="plugin/x/y", opened_at=-1)


class TestChannelsGroupSanitization:
    def test_slashes_become_dots(self):
        assert stream_id_to_channels_group("plugin/a/b/c") == "plugin.a.b.c"

    def test_invalid_chars_become_underscore(self):
        assert stream_id_to_channels_group("plugin/a/b@c") == "plugin.a.b_c"

    def test_alnum_dot_hyphen_underscore_preserved(self):
        assert (
            stream_id_to_channels_group("plugin/a/b-c_d.e")
            == "plugin.a.b-c_d.e"
        )
