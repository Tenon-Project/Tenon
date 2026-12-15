"""PerProcessGpuPort adapter tests (gRPC ProcessService.ConfigurePerProcGpu + TelemetryFallback)."""
from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.node_manager.workers.telemetry_fallback import FALLBACK_TABLE_HANDLERS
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


class _FakeProcessRpc:
    def __init__(self):
        self.calls: list[dict[str, object]] = []

    def configure_per_proc_gpu(self, node_uuid: str, **kwargs):
        self.calls.append({"node_uuid": node_uuid, **kwargs})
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


class _FakeAudit:
    def __init__(self):
        self.events = []

    def write_audit(self, user_id, action, target, detail):
        self.events.append((user_id, action, target, detail))


@pytest.fixture
def super_actor():
    return ActorContext(user_id=1, is_superuser=True, allowed_nodes=(NODE_UUID,))


@pytest.fixture
def adapter():
    rpc = _FakeProcessRpc()
    cache = _FakeCache()
    audit = _FakeAudit()
    a = PerProcessGpuPortAdapter(process_rpc=rpc, audit_publisher=audit, cache_backend=cache)
    a._test_rpc = rpc  # noqa: SLF001 - test convenience
    a._test_cache = cache
    a._test_audit = audit
    return a


class TestEnable:
    def test_enable_dispatches_per_proc_gpu_rpc(self, adapter, super_actor):
        spec = PerProcessGpuEnableSpec(
            node_uuid=NODE_UUID,
            sample_interval_seconds=5,
            batch_seconds=30,
            max_samples_per_batch=60,
        )
        adapter.enable(super_actor, spec)
        assert len(adapter._test_rpc.calls) == 1
        call = adapter._test_rpc.calls[0]
        assert call["node_uuid"] == NODE_UUID
        assert call["mode"] == "enable"
        assert call["enabled"] is True
        assert call["sample_interval_seconds"] == 5
        config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config is not None
        assert config.enabled is True
        assert config.sample_interval_seconds == 5
        assert config.batch_seconds == 30
        assert any(evt[1] == "plugin.per_process_gpu.enable" for evt in adapter._test_audit.events)

    def test_enable_rejects_out_of_range_interval(self):
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID, sample_interval_seconds=0)

    def test_enable_rejects_out_of_range_interval_high(self):
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID, sample_interval_seconds=999)

    def test_enable_rejects_empty_node_uuid(self):
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid="", sample_interval_seconds=5)


class TestDisable:
    def test_disable_dispatches_per_proc_gpu_rpc(self, adapter, super_actor):
        adapter.disable(super_actor, NODE_UUID)
        assert len(adapter._test_rpc.calls) == 1
        assert adapter._test_rpc.calls[0]["mode"] == "disable"
        assert adapter._test_rpc.calls[0]["enabled"] is False
        config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config is not None
        assert config.enabled is False


class TestAnonymousOwnerBoundDisable:
    """Worker 清理路径：无最终用户时只允许关闭本插件开启的采样。"""

    def _enable(self, adapter, super_actor, owner: str) -> None:
        adapter.enable(
            super_actor,
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID),
            owner_plugin_id=owner,
        )

    def test_owner_matched_anonymous_disable_succeeds(self, adapter, super_actor):
        self._enable(adapter, super_actor, "training-runner-venv")
        worker_actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_UUID,))

        adapter.disable(
            worker_actor,
            NODE_UUID,
            owner_plugin_id="training-runner-venv",
            allow_anonymous=True,
        )

        assert adapter._test_rpc.calls[-1]["mode"] == "disable"
        config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config is not None
        assert config.enabled is False
        assert config.owner_plugin_id == "training-runner-venv"

    def test_owner_mismatch_is_rejected(self, adapter, super_actor):
        self._enable(adapter, super_actor, "training-runner-venv")
        worker_actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_UUID,))

        with pytest.raises(PermissionError):
            adapter.disable(
                worker_actor,
                NODE_UUID,
                owner_plugin_id="training-runner-docker",
                allow_anonymous=True,
            )

        config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config is not None and config.enabled is True

    def test_missing_config_is_noop(self, adapter):
        worker_actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_UUID,))
        adapter.disable(
            worker_actor,
            NODE_UUID,
            owner_plugin_id="training-runner-venv",
            allow_anonymous=True,
        )
        assert adapter._test_rpc.calls == []


class TestConfigure:
    def test_configure_dispatches_per_proc_gpu_rpc(self, adapter, super_actor):
        cfg = PerProcessGpuConfig(
            enabled=True,
            sample_interval_seconds=10,
            batch_seconds=60,
            max_samples_per_batch=120,
        )
        adapter.configure(super_actor, NODE_UUID, cfg)
        assert len(adapter._test_rpc.calls) == 1
        assert adapter._test_rpc.calls[0]["mode"] == "configure"
        config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config == cfg

    def test_configure_owner_cannot_be_spoofed(self, adapter, super_actor):
        """插件传入的 owner 不得覆盖宿主识别的调用插件身份。"""
        cfg = PerProcessGpuConfig(
            enabled=True,
            sample_interval_seconds=10,
            batch_seconds=60,
            max_samples_per_batch=120,
            owner_plugin_id="another-plugin",
        )
        adapter.configure(
            super_actor, NODE_UUID, cfg, owner_plugin_id="training-runner-docker",
        )
        config = adapter.get_node_config(super_actor, NODE_UUID)
        assert config is not None
        assert config.owner_plugin_id == "training-runner-docker"


class TestFallbackTableHandler:
    def test_per_process_gpu_fallback_handler_is_registered(self):
        assert "st_node_accelerator_process" in FALLBACK_TABLE_HANDLERS
        assert callable(FALLBACK_TABLE_HANDLERS["st_node_accelerator_process"])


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
