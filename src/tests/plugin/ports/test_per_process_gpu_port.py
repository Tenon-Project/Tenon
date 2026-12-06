"""PerProcessGpuPort adapter tests.

Validates:
- enable/disable/configure dispatch SIGNED actions via NodeCommandBus.
- get_node_config reads back from the reconcile cache.
- batch ingest enqueues the worker task.
- TelemetryPort can query st_node_accelerator_process when in manifest allowlist.

Uses a fake NodeCommandBus and an in-memory cache to keep tests hermetic.
"""
from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.node_manager.protocol import (
    NODE_PER_PROC_GPU_CONFIGURE,
    NODE_PER_PROC_GPU_DISABLE,
    NODE_PER_PROC_GPU_ENABLE,
)
from src.apps.plugin.core.port_adapters import PerProcessGpuPortAdapter, TelemetryPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.per_process_gpu import (
    PerProcessGpuConfig,
    PerProcessGpuEnableSpec,
)
from src.apps.plugin.ports.telemetry import (
    TelemetryAccessSpec,
    TelemetryFilter,
    TelemetryTimeRange,
)


NODE_UUID = "11111111-2222-3333-4444-555555555555"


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


class _FakeAudit:
    def __init__(self):
        self.events = []

    def write_audit(self, user_id, action, target, detail):
        self.events.append((user_id, action, target, detail))


@pytest.fixture
def super_actor():
    return ActorContext(user_id=1, is_superuser=True)


@pytest.fixture
def adapter():
    bus = _FakeBus()
    cache = _FakeCache()
    audit = _FakeAudit()
    a = PerProcessGpuPortAdapter(node_command_bus=bus, audit_publisher=audit, cache_backend=cache)
    a._test_bus = bus  # noqa: SLF001 - test convenience
    a._test_cache = cache
    a._test_audit = audit
    return a


def _bypass_node_check():
    return patch.object(
        PerProcessGpuPortAdapter,
        "_check_node_access",
        staticmethod(lambda actor, node_uuid: None),
    )


class TestEnable:
    def test_enable_dispatches_signed_enable_action(self, adapter, super_actor):
        spec = PerProcessGpuEnableSpec(
            node_uuid=NODE_UUID,
            sample_interval_seconds=5,
            batch_seconds=30,
            max_samples_per_batch=60,
        )
        with _bypass_node_check():
            adapter.enable(super_actor, spec)
            assert len(adapter._test_bus.sent) == 1
            msg = adapter._test_bus.sent[0]
            assert msg.action == NODE_PER_PROC_GPU_ENABLE
            assert msg.node_uuid == NODE_UUID
            extra = dict(msg.extra)
            nc = extra["__node_command__"]
            assert nc["requires_signature"] is True
            assert nc["command_action"] == NODE_PER_PROC_GPU_ENABLE
            config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config is not None
        assert config.enabled is True
        assert config.sample_interval_seconds == 5
        assert config.batch_seconds == 30
        assert any(evt[1] == "plugin.per_process_gpu.enable" for evt in adapter._test_audit.events)

    def test_enable_rejects_out_of_range_interval(self):
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID, sample_interval_seconds=0)
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID, sample_interval_seconds=999)

    def test_enable_rejects_empty_node_uuid(self):
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid="", sample_interval_seconds=5)


class TestDisable:
    def test_disable_dispatches_signed_disable_action(self, adapter, super_actor):
        with _bypass_node_check():
            adapter.disable(super_actor, NODE_UUID)
            assert len(adapter._test_bus.sent) == 1
            assert adapter._test_bus.sent[0].action == NODE_PER_PROC_GPU_DISABLE
            config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config is not None
        assert config.enabled is False


class TestConfigure:
    def test_configure_dispatches_signed_configure_action(self, adapter, super_actor):
        cfg = PerProcessGpuConfig(
            enabled=True,
            sample_interval_seconds=10,
            batch_seconds=60,
            max_samples_per_batch=120,
        )
        with _bypass_node_check():
            adapter.configure(super_actor, NODE_UUID, cfg)
            assert len(adapter._test_bus.sent) == 1
            assert adapter._test_bus.sent[0].action == NODE_PER_PROC_GPU_CONFIGURE
            config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config == cfg


class TestBatchIngestEnqueuesWorker:
    def test_batch_handler_enqueues_ingest_worker(self):
        from src.apps.node_manager.node_client import per_proc_gpu as panel_handler

        enqueued = []

        class _FakeQ:
            @staticmethod
            def enqueue(queue, task_type, payload, idempotency_key=None):
                enqueued.append((queue, task_type, payload))
                return "task-id"

        class _FakeConsumer:
            _node_client__node_uuid = NODE_UUID

        sample = {
            "ts": 1_700_000_000_000_000_000,
            "accelerator_id": "GPU-uuid",
            "pid": 1234,
            "container_id": "host",
            "process_start_time_ns": 500_000_000_000_000,
            "gpu_mem_used_bytes": 1024,
            "sm_util_pct": 50.0,
            "enc_util_pct": 0.0,
            "dec_util_pct": 0.0,
            "job_id_hint": "",
        }
        data = {"samples": [sample]}

        import asyncio

        loop = asyncio.new_event_loop()
        try:
            with patch.object(panel_handler, "TaskQueue", _FakeQ):
                loop.run_until_complete(panel_handler.per_proc_gpu_batch(_FakeConsumer(), data))
        finally:
            loop.close()

        assert len(enqueued) == 1
        assert enqueued[0][1] == "telemetry:ingest_per_process_gpu"
        assert enqueued[0][2]["node_uuid"] == NODE_UUID
        assert len(enqueued[0][2]["samples"]) == 1
        assert enqueued[0][2]["samples"][0]["process_start_time_ns"] == 500_000_000_000_000


class TestQueryViaTelemetryPort:
    def test_query_super_table_via_telemetry_port_allowlist(self):
        from django.test import override_settings

        TelemetryPortAdapter.reset()

        class _FakeClient:
            def __init__(self):
                self.executed = []

            def query(self, sql):
                self.executed.append(sql)
                return [{
                    "ts": 1_700_000_000_000,
                    "node_uuid": NODE_UUID,
                    "accelerator_id": "GPU-x",
                    "pid": 9999,
                    "container_id": "host",
                    "process_start_time_ns": 12345,
                    "gpu_mem_used_bytes": 4096,
                    "sm_util_pct": 75.0,
                }]

        fake_client = _FakeClient()
        adapter = TelemetryPortAdapter(
            client=fake_client,
            manifest_lookup=lambda plugin_id: (
                TelemetryAccessSpec(super_table="st_node_accelerator_process", scope="all_nodes"),
            ),
            project_access_check=lambda actor, project_id: True,
        )
        with override_settings(TDENGINE={
            "URL": "http://tdengine.example.test:6041",
            "USER": "root",
            "PASSWORD": "x",
            "DATABASE": "sm",
            "KEEP_DAYS": 180,
        }):
            rows = adapter.query(
                plugin_id="sample-scheduler",
                actor_context=ActorContext(user_id=1, is_superuser=True),
                super_table="st_node_accelerator_process",
                filters=(TelemetryFilter(field="node_uuid", op="eq", value=NODE_UUID),),
                time_range=TelemetryTimeRange(start_ts=1_700_000_000, end_ts=1_700_000_300),
            )
        assert len(rows) == 1
        tags = dict(rows[0].tags)
        assert tags["node_uuid"] == NODE_UUID
        assert tags["pid"] == 9999
        sql = fake_client.executed[0]
        assert "st_node_accelerator_process" in sql
        assert f"node_uuid = '{NODE_UUID}'" in sql
        TelemetryPortAdapter.reset()
