"""PerProcessGpuPort security boundary tests."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.plugin.core.port_adapters import PerProcessGpuPortAdapter, TelemetryPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.per_process_gpu import (
    PerProcessGpuConfig,
    PerProcessGpuEnableSpec,
    PerProcessGpuSample,
)
from src.apps.plugin.ports.telemetry import (
    TelemetryAccessDenied,
    TelemetryAccessSpec,
    TelemetryFilter,
    TelemetryTimeRange,
)
from src.apps.tdengine.fallback import write_accelerator_process_batch
from src.gen.tenon_proto.method_policy import METHOD_POLICIES


NODE_A = "11111111-2222-3333-4444-555555555555"
NODE_B = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"


def test_per_proc_gpu_grpc_rpcs_are_signed_critical():
    assert METHOD_POLICIES["/tenon.node.v1.ProcessService/ConfigurePerProcGpu"].critical is True
    assert METHOD_POLICIES["/tenon.gateway.v1.NodeTelemetryService/PushTelemetry"].service == "tenon.gateway.v1.NodeTelemetryService"


class _FakeRpc:
    def __init__(self):
        self.calls = []

    def configure_per_proc_gpu(self, node_uuid, **kwargs):
        self.calls.append((node_uuid, kwargs))
        return {"ok": True}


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
    rpc = _FakeRpc()
    adapter = PerProcessGpuPortAdapter(process_rpc=rpc, cache_backend=_FakeCache())
    actor = ActorContext(user_id=42, is_superuser=False, allowed_nodes=(NODE_A,))
    spec = PerProcessGpuEnableSpec(node_uuid=NODE_B, sample_interval_seconds=5)

    with patch.object(PerProcessGpuPortAdapter, "_check_node_access", staticmethod(
        lambda actor, node_uuid: (_ for _ in ()).throw(PermissionError(f"no access {node_uuid}"))
    )):
        with pytest.raises(PermissionError):
            adapter.enable(actor, spec)
    assert rpc.calls == []


def test_disable_without_node_access_denied():
    rpc = _FakeRpc()
    adapter = PerProcessGpuPortAdapter(process_rpc=rpc, cache_backend=_FakeCache())
    actor = ActorContext(user_id=42, is_superuser=False, allowed_nodes=(NODE_A,))

    with patch.object(PerProcessGpuPortAdapter, "_check_node_access", staticmethod(
        lambda actor, node_uuid: (_ for _ in ()).throw(PermissionError("no access"))
    )):
        with pytest.raises(PermissionError):
            adapter.disable(actor, NODE_B)
    assert rpc.calls == []


def test_configure_without_node_access_denied():
    rpc = _FakeRpc()
    adapter = PerProcessGpuPortAdapter(process_rpc=rpc, cache_backend=_FakeCache())
    actor = ActorContext(user_id=42, is_superuser=False, allowed_nodes=(NODE_A,))
    cfg = PerProcessGpuConfig(
        enabled=True, sample_interval_seconds=5, batch_seconds=30, max_samples_per_batch=60,
    )

    with patch.object(PerProcessGpuPortAdapter, "_check_node_access", staticmethod(
        lambda actor, node_uuid: (_ for _ in ()).throw(PermissionError("no access"))
    )):
        with pytest.raises(PermissionError):
            adapter.configure(actor, NODE_B, cfg)
    assert rpc.calls == []


@pytest.mark.django_db
def test_ingest_rejects_sample_missing_process_start_time():
    bad_sample = {
        "ts": 1_700_000_000_000_000_000,
        "accelerator_id": "GPU-x",
        "pid": 1234,
        "container_id": "host",
    }
    assert write_accelerator_process_batch(NODE_A, [bad_sample]) == 0
    with pytest.raises((TypeError, ValueError)):
        PerProcessGpuSample(**bad_sample, node_uuid=NODE_A)


def test_ingest_rejects_unknown_sample_field_on_typed_sample():
    sample_with_extra = {
        "ts": 1_700_000_000_000_000_000,
        "node_uuid": NODE_A,
        "accelerator_id": "GPU-x",
        "pid": 1234,
        "container_id": "host",
        "process_start_time_ns": 500,
        "rogue_field": "rejected",
    }
    with pytest.raises(TypeError):
        PerProcessGpuSample(**sample_with_extra)


@pytest.mark.django_db
def test_ingest_drops_non_dict_samples_silently():
    assert write_accelerator_process_batch(NODE_A, ["not-a-dict", 123, None]) == 0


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
