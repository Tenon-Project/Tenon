"""SingleNodeCommandPort 单元测试。

验证：
- ``execute_on_node`` 通过 NodeCommandBus 派发并返回 ``CommandHandle`` (request_id)
- ``stream_command_output`` 通过 Redis Stream 逐 chunk yield，直到 ``_done`` 哨兵
- ``get_command_handle`` 在节点完成后返回带 ``exit_code`` 的 ``CommandResult``
"""
from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import patch

import pytest

from src.apps.plugin.core.port_adapters import (
    CommandPortAdapter,
    publish_command_completion_sentinel,
    publish_command_output_chunk,
    update_command_handle_completion,
)
from src.apps.plugin.ports.command import (
    ActorContext,
    CommandHandle,
    CommandOutputChunk,
    CommandResult,
)


class _FakeBus:
    sent: list[Any] = []

    def send_channel_message_sync(self, message):
        type(self).sent.append(message)

    async def send(self, command):
        type(self).sent.append(command)

    @classmethod
    def reset(cls):
        cls.sent = []


@pytest.fixture
def fake_bus():
    _FakeBus.reset()
    instance = _FakeBus()
    with patch("src.apps.plugin.core.port_adapters.default_node_command_bus", instance, create=True):
        with patch("src.apps.core.realtime.node_command_bus.default_node_command_bus", instance):
            yield _FakeBus


@pytest.fixture
def actor_superuser():
    return ActorContext(user_id=1, is_superuser=True)


@pytest.fixture
def actor_regular():
    return ActorContext(user_id=42, is_superuser=False, allowed_nodes=("node-allowed-uuid",))


@pytest.fixture
def adapter():
    return CommandPortAdapter()


@pytest.fixture(autouse=True)
def _patch_node_access():
    """Bypass DB-backed Node lookup so unit tests don't need the ORM."""
    def _ok(self, actor_context, node_uuid, **_kwargs):
        if actor_context.is_superuser:
            return
        allowed = set(actor_context.allowed_nodes or ())
        if allowed and node_uuid not in allowed:
            raise PermissionError(f"actor 无权访问节点: {node_uuid}")

    with patch.object(CommandPortAdapter, "_check_node_access", _ok), \
            patch.object(CommandPortAdapter, "_check_node_command_support", lambda self, node_uuid: None):
        yield


@pytest.fixture(autouse=True)
def _mute_audit():
    with patch("src.apps.plugin.core.port_adapters.write_registered_audit"):
        yield


def test_execute_returns_handle_with_request_id(adapter, fake_bus, actor_superuser):
    handle = adapter.execute_on_node(
        actor_superuser,
        "node-uuid-a",
        "echo hi",
        base_path="/",
        timeout_seconds=10,
    )

    assert isinstance(handle, CommandHandle)
    assert handle.node_uuid == "node-uuid-a"
    assert len(handle.handle_id) > 0
    assert len(fake_bus.sent) == 1

    sent = fake_bus.sent[0]
    assert sent.action == "node:exec_shell_single"
    assert sent.node_uuid == "node-uuid-a"
    assert sent.request_id == handle.handle_id
    assert sent.payload["shell"] == "echo hi"
    assert sent.payload["request_id"] == handle.handle_id
    assert sent.payload["timeout_seconds"] == 10
    assert sent.payload["max_output_lines"] == CommandPortAdapter.MAX_OUTPUT_LINES
    # The signing policy is enforced by the action registry; verify the action
    # is registered as SIGNED so the consumer will sign on send.
    from src.apps.node_manager.protocol import get_action, SecurityLevel
    spec = get_action("node:exec_shell_single")
    assert spec is not None and spec.security == SecurityLevel.SIGNED


@pytest.mark.asyncio
async def test_stream_yields_chunks_then_terminal_event(adapter, fake_bus, actor_superuser):
    handle = adapter.execute_on_node(actor_superuser, "node-uuid-b", "ls", timeout_seconds=5)

    # In-memory fake of the Redis Stream client surface used by the adapter.
    stream_store: dict[str, list[tuple[str, dict]]] = {}
    counter = [0]

    class _FakeRedis:
        def xadd(self, key, fields, maxlen=None):
            counter[0] += 1
            msg_id = f"{counter[0]}-0"
            stream_store.setdefault(key, []).append((msg_id, fields))
            return msg_id

        def xread(self, streams, count=64, block=0):
            results = []
            for key, last_id in streams.items():
                rows = stream_store.get(key, [])
                pending = [r for r in rows if r[0] > last_id]
                if pending:
                    results.append((key, pending[:count]))
            return results

    fake_redis = _FakeRedis()

    class _FakeClient:
        def get_client(self):
            return fake_redis

    from django.core.cache import cache
    with patch.object(cache, "client", _FakeClient(), create=True), \
            patch("src.apps.core.realtime.pending_result.get_redis_client", return_value=fake_redis):
        publish_command_output_chunk(handle.handle_id, stream="stdout", seq=0, payload=b"hello\n")
        publish_command_output_chunk(handle.handle_id, stream="stderr", seq=1, payload=b"warn\n")
        publish_command_completion_sentinel(handle.handle_id)

        collected: list[CommandOutputChunk] = []

        async def _collect():
            async for chunk in adapter.stream_command_output(handle.handle_id):
                collected.append(chunk)

        await asyncio.wait_for(_collect(), timeout=5)

    assert len(collected) == 3
    assert collected[0].stream == "stdout" and collected[0].bytes == b"hello\n"
    assert collected[1].stream == "stderr" and collected[1].bytes == b"warn\n"
    assert collected[2].stream == "_done"


def test_read_command_output_collects_until_done(adapter, fake_bus, actor_superuser):
    handle = adapter.execute_on_node(actor_superuser, "node-uuid-b", "ls", timeout_seconds=5)

    stream_store: dict[str, list[tuple[str, dict]]] = {}
    counter = [0]

    class _FakeRedis:
        def xadd(self, key, fields, maxlen=None):
            counter[0] += 1
            msg_id = f"{counter[0]}-0"
            stream_store.setdefault(key, []).append((msg_id, fields))
            return msg_id

        def xread(self, streams, count=64, block=0):
            results = []
            for key, last_id in streams.items():
                rows = stream_store.get(key, [])
                pending = [r for r in rows if r[0] > last_id]
                if pending:
                    results.append((key, pending[:count]))
            return results

    fake_redis = _FakeRedis()

    class _FakeClient:
        def get_client(self):
            return fake_redis

    from django.core.cache import cache
    with patch.object(cache, "client", _FakeClient(), create=True), \
            patch("src.apps.core.realtime.pending_result.get_redis_client", return_value=fake_redis):
        publish_command_output_chunk(handle.handle_id, stream="stdout", seq=0, payload=b"hello\n")
        publish_command_output_chunk(handle.handle_id, stream="stdout", seq=1, payload=b"world\n")
        publish_command_completion_sentinel(handle.handle_id)

        result = adapter.read_command_output(handle.handle_id, wait_seconds=1, max_bytes=1024)

    assert result["done"] is True
    assert result["bytes"] == 12
    assert result["chunks"][0]["text"] == "hello\n"
    assert result["chunks"][1]["text"] == "world\n"


def test_get_handle_returns_completed_after_node_response(adapter, fake_bus, actor_superuser):
    handle = adapter.execute_on_node(actor_superuser, "node-uuid-c", "true", timeout_seconds=5)

    pending = adapter.get_command_handle(handle.handle_id)
    assert isinstance(pending, CommandResult)
    assert pending.exit_code is None
    assert pending.finished_at is None
    assert pending.truncated is False

    update_command_handle_completion(
        handle.handle_id, exit_code=0, finished_at=1_700_000_500, truncated=False
    )
    final = adapter.get_command_handle(handle.handle_id)
    assert final is not None
    assert final.exit_code == 0
    assert final.finished_at == 1_700_000_500
    assert final.truncated is False


def test_invalid_timeout_rejected(adapter, fake_bus, actor_superuser):
    with pytest.raises(ValueError, match="timeout_seconds"):
        adapter.execute_on_node(actor_superuser, "node-x", "ls", timeout_seconds=0)
    with pytest.raises(ValueError, match="timeout_seconds"):
        adapter.execute_on_node(actor_superuser, "node-x", "ls", timeout_seconds=99999)
    assert fake_bus.sent == []


def test_empty_shell_rejected(adapter, fake_bus, actor_superuser):
    with pytest.raises(ValueError, match="shell"):
        adapter.execute_on_node(actor_superuser, "node-x", "   ", timeout_seconds=5)


def test_node_command_support_requires_capability_and_safe_flag():
    from types import SimpleNamespace

    assert CommandPortAdapter._node_supports_command(SimpleNamespace(
        capabilities=["node:exec_shell_single"],
        safe_flags={"execute_command": True},
    )) is True
    assert CommandPortAdapter._node_supports_command(SimpleNamespace(
        capabilities=[],
        safe_flags={"execute_command": True},
    )) is False
    assert CommandPortAdapter._node_supports_command(SimpleNamespace(
        capabilities=["node:exec_shell_single"],
        safe_flags={"execute_command": False},
    )) is False


def test_execute_rejects_node_without_command_support(adapter, fake_bus, actor_superuser):
    with patch.object(
        CommandPortAdapter,
        "_check_node_command_support",
        side_effect=PermissionError("节点未启用通用单节点命令能力"),
    ):
        with pytest.raises(PermissionError, match="通用单节点命令能力"):
            adapter.execute_on_node(actor_superuser, "node-x", "ls", timeout_seconds=5)
    assert fake_bus.sent == []


def test_get_handle_returns_none_for_unknown(adapter):
    assert adapter.get_command_handle("non-existent") is None
    assert adapter.get_command_handle("") is None


def test_command_handle_dataclass_is_frozen():
    handle = CommandHandle(handle_id="abc", node_uuid="n", started_at=1)
    with pytest.raises(Exception):
        handle.handle_id = "x"  # type: ignore[misc]


def test_command_output_chunk_validates_fields():
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="", stream="stdout", seq=0, bytes=b"")
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="h", stream="bogus", seq=0, bytes=b"")
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="h", stream="stdout", seq=-1, bytes=b"")
    with pytest.raises(ValueError):
        CommandOutputChunk(handle_id="h", stream="stdout", seq=0, bytes="not-bytes")


def test_actor_context_validates_user_id():
    with pytest.raises(ValueError):
        ActorContext(user_id=0)
    with pytest.raises(ValueError):
        ActorContext(user_id=-1)
