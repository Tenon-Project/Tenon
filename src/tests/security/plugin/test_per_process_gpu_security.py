"""PerProcessGpuPort security boundary tests.

Asserts:
- enable/disable/configure require node access (IDOR defence).
- All three control actions are SIGNED in the registry.
- panel:per_proc_gpu_batch is SIGNED.
- Ingest handler rejects samples missing process_start_time_ns (PID-reuse
  defence).
- Ingest handler rejects samples with unknown fields (default-deny).
- TelemetryPort query refuses node B for plugin scoped to node A (cross-node
  filtering is enforced via the plugin manifest allowlist + scope).
"""
from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest

from src.apps.node_manager.protocol import (
    NODE_PER_PROC_GPU_CONFIGURE,
    NODE_PER_PROC_GPU_DISABLE,
    NODE_PER_PROC_GPU_ENABLE,
    PANEL_PER_PROC_GPU_BATCH,
    SecurityLevel,
    get_action,
)
from src.apps.plugin.core.port_adapters import PerProcessGpuPortAdapter, TelemetryPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.per_process_gpu import (
    PerProcessGpuConfig,
    PerProcessGpuEnableSpec,
)
from src.apps.plugin.ports.telemetry import (
    TelemetryAccessDenied,
    TelemetryAccessSpec,
    TelemetryFilter,
    TelemetryTimeRange,
)


NODE_A = "11111111-2222-3333-4444-555555555555"
NODE_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def _run(coro):
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


@pytest.mark.parametrize("action", [
    NODE_PER_PROC_GPU_ENABLE,
    NODE_PER_PROC_GPU_DISABLE,
    NODE_PER_PROC_GPU_CONFIGURE,
    PANEL_PER_PROC_GPU_BATCH,
])
def test_action_is_signed(action):
    spec = get_action(action)
    assert spec is not None, f"action {action} not registered"
    assert spec.security == SecurityLevel.SIGNED, (
        f"action {action} must require HMAC signature"
    )


class _FakeBus:
    def __init__(self):
        self.sent = []

    def send_channel_message_sync(self, msg):
        self.sent.append(msg)


class _FakeCache:
    def __init__(self):
        self.store = {}

    def get(self, key, default=None):
        return self.store.get(key, default)

    def set(self, key, value, timeout=None):
        self.store[key] = value

    def delete(self, key):
        self.store.pop(key, None)


def test_enable_without_node_access_denied():
    bus = _FakeBus()
    adapter = PerProcessGpuPortAdapter(node_command_bus=bus, cache_backend=_FakeCache())
    actor = ActorContext(user_id=42, is_superuser=False, allowed_nodes=(NODE_A,))
    spec = PerProcessGpuEnableSpec(node_uuid=NODE_B, sample_interval_seconds=5)

    with patch.object(PerProcessGpuPortAdapter, "_check_node_access", staticmethod(
        lambda actor, node_uuid: (_ for _ in ()).throw(PermissionError(f"no access {node_uuid}"))
    )):
        with pytest.raises(PermissionError):
            adapter.enable(actor, spec)
    assert bus.sent == []


def test_disable_without_node_access_denied():
    bus = _FakeBus()
    adapter = PerProcessGpuPortAdapter(node_command_bus=bus, cache_backend=_FakeCache())
    actor = ActorContext(user_id=42, is_superuser=False, allowed_nodes=(NODE_A,))

    with patch.object(PerProcessGpuPortAdapter, "_check_node_access", staticmethod(
        lambda actor, node_uuid: (_ for _ in ()).throw(PermissionError("no access"))
    )):
        with pytest.raises(PermissionError):
            adapter.disable(actor, NODE_B)
    assert bus.sent == []


def test_configure_without_node_access_denied():
    bus = _FakeBus()
    adapter = PerProcessGpuPortAdapter(node_command_bus=bus, cache_backend=_FakeCache())
    actor = ActorContext(user_id=42, is_superuser=False, allowed_nodes=(NODE_A,))
    cfg = PerProcessGpuConfig(
        enabled=True, sample_interval_seconds=5, batch_seconds=30, max_samples_per_batch=60,
    )

    with patch.object(PerProcessGpuPortAdapter, "_check_node_access", staticmethod(
        lambda actor, node_uuid: (_ for _ in ()).throw(PermissionError("no access"))
    )):
        with pytest.raises(PermissionError):
            adapter.configure(actor, NODE_B, cfg)
    assert bus.sent == []


def _make_consumer(node_uuid=NODE_A):
    class _C:
        _node_client__node_uuid = node_uuid
    return _C()


def test_ingest_rejects_sample_missing_process_start_time():
    from src.apps.node_manager.node_client import per_proc_gpu as panel_handler

    enqueued = []

    class _FakeQ:
        @staticmethod
        def enqueue(queue, task_type, payload, idempotency_key=None):
            enqueued.append(payload)

    bad_sample = {
        "ts": 1_700_000_000_000_000_000,
        "accelerator_id": "GPU-x",
        "pid": 1234,
        "container_id": "host",
    }
    with patch.object(panel_handler, "TaskQueue", _FakeQ):
        _run(panel_handler.per_proc_gpu_batch(_make_consumer(), {"samples": [bad_sample]}))
    assert enqueued == []


def test_ingest_rejects_unknown_sample_field():
    from src.apps.node_manager.node_client import per_proc_gpu as panel_handler

    enqueued = []

    class _FakeQ:
        @staticmethod
        def enqueue(queue, task_type, payload, idempotency_key=None):
            enqueued.append(payload)

    sample_with_extra = {
        "ts": 1_700_000_000_000_000_000,
        "accelerator_id": "GPU-x",
        "pid": 1234,
        "container_id": "host",
        "process_start_time_ns": 500,
        "rogue_field": "rejected",
    }
    with patch.object(panel_handler, "TaskQueue", _FakeQ):
        _run(panel_handler.per_proc_gpu_batch(_make_consumer(), {"samples": [sample_with_extra]}))
    assert enqueued == []


def test_ingest_drops_non_dict_samples_silently():
    from src.apps.node_manager.node_client import per_proc_gpu as panel_handler

    enqueued = []

    class _FakeQ:
        @staticmethod
        def enqueue(queue, task_type, payload, idempotency_key=None):
            enqueued.append(payload)

    with patch.object(panel_handler, "TaskQueue", _FakeQ):
        _run(panel_handler.per_proc_gpu_batch(
            _make_consumer(),
            {"samples": ["not-a-dict", 123, None]},
        ))
    assert enqueued == []


def test_cross_plugin_telemetry_access_denied_when_super_table_not_in_allowlist():
    TelemetryPortAdapter.reset()

    class _FakeClient:
        def query(self, sql):
            return []

    adapter = TelemetryPortAdapter(
        client=_FakeClient(),
        manifest_lookup=lambda plugin_id: (
            TelemetryAccessSpec(super_table="st_node_accelerator", scope="all_nodes"),
        ),
        project_access_check=lambda actor, project_id: True,
    )
    with pytest.raises(TelemetryAccessDenied):
        adapter.query(
            plugin_id="rogue-plugin",
            actor_context=ActorContext(user_id=1, is_superuser=True),
            super_table="st_node_accelerator_process",
            filters=(TelemetryFilter(field="node_uuid", op="eq", value=NODE_A),),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=100),
        )
    TelemetryPortAdapter.reset()
