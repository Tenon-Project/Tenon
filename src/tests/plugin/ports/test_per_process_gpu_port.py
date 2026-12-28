"""按进程 GPU 遥测端口适配器测试（gRPC ProcessService.ConfigurePerProcGpu + TelemetryFallback）。"""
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
    """记录按进程 GPU 配置调用的假 RPC 客户端。"""

    def __init__(self):
        """初始化调用记录列表。"""
        self.calls: list[dict[str, object]] = []

    def configure_per_proc_gpu(self, node_uuid: str, **kwargs):
        """记录一次配置调用并返回成功结果。"""
        self.calls.append({"node_uuid": node_uuid, **kwargs})
        return {"ok": True}


class _FakeCache:
    """基于字典的假缓存后端，用于校验节点配置的读写与清理。"""

    def __init__(self):
        """初始化空存储。"""
        self.store = {}

    def get(self, key, default=None):
        """读取缓存值，缺失时返回默认值。"""
        return self.store.get(key, default)

    def set(self, key, value, timeout=None):
        """写入缓存值。"""
        self.store[key] = value

    def delete(self, key):
        """删除缓存键，键不存在时静默忽略。"""
        self.store.pop(key, None)


class _FakeAudit:
    """记录审计写入的假审计发布器。"""

    def __init__(self):
        """初始化审计事件记录列表。"""
        self.events = []

    def write_audit(self, user_id, action, target, detail):
        """记录一次审计事件。"""
        self.events.append((user_id, action, target, detail))


@pytest.fixture
def super_actor():
    """提供一个具备超管身份且仅授权目标节点的操作者上下文。"""
    return ActorContext(user_id=1, is_superuser=True, allowed_nodes=(NODE_UUID,))


@pytest.fixture
def adapter():
    """构造接入假 RPC、假缓存与假审计的按进程 GPU 端口适配器。"""
    rpc = _FakeProcessRpc()
    cache = _FakeCache()
    audit = _FakeAudit()
    a = PerProcessGpuPortAdapter(process_rpc=rpc, audit_publisher=audit, cache_backend=cache)
    a._test_rpc = rpc  # noqa: SLF001 - test convenience
    a._test_cache = cache
    a._test_audit = audit
    return a


class TestEnable:
    """按进程 GPU 采样启用路径的行为与参数校验。"""

    def test_enable_dispatches_per_proc_gpu_rpc(self, adapter, super_actor):
        """验证启用采样会下发 RPC、落缓存配置并写审计事件。"""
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
        """验证采样间隔为 0 时被拒绝。"""
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID, sample_interval_seconds=0)

    def test_enable_rejects_out_of_range_interval_high(self):
        """验证采样间隔超过上限时被拒绝。"""
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID, sample_interval_seconds=999)

    def test_enable_rejects_empty_node_uuid(self):
        """验证节点 UUID 为空时被拒绝。"""
        with pytest.raises(ValueError):
            PerProcessGpuEnableSpec(node_uuid="", sample_interval_seconds=5)


class TestDisable:
    """按进程 GPU 采样禁用路径的行为。"""

    def test_disable_dispatches_per_proc_gpu_rpc(self, adapter, super_actor):
        """验证禁用采样会下发 disable 模式 RPC 并把配置标记为关闭。"""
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
        """以指定 owner 插件身份启用一次采样，作为后续用例的前置状态。"""
        adapter.enable(
            super_actor,
            PerProcessGpuEnableSpec(node_uuid=NODE_UUID),
            owner_plugin_id=owner,
        )

    def test_owner_matched_anonymous_disable_succeeds(self, adapter, super_actor):
        """验证 owner 匹配的匿名清理请求可成功关闭采样。"""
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
        """验证 owner 不匹配时匿名关闭被拒绝，且原配置保持不变。"""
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
        """验证无对应配置时匿名关闭为空操作，不下发任何 RPC。"""
        worker_actor = ActorContext(user_id=7, is_superuser=False, allowed_nodes=(NODE_UUID,))
        adapter.disable(
            worker_actor,
            NODE_UUID,
            owner_plugin_id="training-runner-venv",
            allow_anonymous=True,
        )
        assert adapter._test_rpc.calls == []


class TestConfigure:
    """按进程 GPU 采样配置更新路径的行为。"""

    def test_configure_dispatches_per_proc_gpu_rpc(self, adapter, super_actor):
        """验证配置更新下发 configure 模式 RPC 并原样落库缓存配置。"""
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
    """TDengine 降级表处理器的注册情况。"""

    def test_per_process_gpu_fallback_handler_is_registered(self):
        """验证按进程加速器采样的降级表处理器已注册且可调用。"""
        assert "st_node_accelerator_process" in FALLBACK_TABLE_HANDLERS
        assert callable(FALLBACK_TABLE_HANDLERS["st_node_accelerator_process"])


class TestQueryViaTelemetryPort:
    """经遥测端口按超级表白名单查询按进程 GPU 采样的路径。"""

    def test_query_super_table_via_telemetry_port_allowlist(self):
        """验证按进程 GPU 超级表在白名单内时可查询，且过滤条件被正确拼入 SQL。"""
        from django.test import override_settings

        TelemetryPortAdapter.reset()

        class _FakeClient:
            """记录执行 SQL 的假 TDengine 客户端。"""

            def __init__(self):
                """初始化 SQL 执行记录列表。"""
                self.executed = []

            def query(self, sql):
                """记录 SQL 并返回一行预置的采样数据。"""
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
