"""PerProcessGpuPort 的安全边界测试。

覆盖跨节点启停与配置拒绝、采样载荷的字段校验（缺失进程启动时间、
未知字段、非字典条目）以及遥测超级表白名单外的跨插件访问拒绝。
"""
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
    """按进程 GPU 配置走签名关键方法，遥测上报走网关遥测服务。"""
    assert METHOD_POLICIES["/tenon.node.v1.ProcessService/ConfigurePerProcGpu"].critical is True
    assert METHOD_POLICIES["/tenon.gateway.v1.NodeTelemetryService/PushTelemetry"].service == "tenon.gateway.v1.NodeTelemetryService"


class _FakeRpc:
    """记录节点下发的假 RPC。"""

    def __init__(self):
        """初始化调用记录列表。"""
        self.calls = []

    def configure_per_proc_gpu(self, node_uuid, **kwargs):
        """记录一次配置下发并返回成功。"""
        self.calls.append((node_uuid, kwargs))
        return {"ok": True}


class _FakeCache:
    """最小内存缓存替身。"""

    def __init__(self):
        """初始化空存储字典。"""
        self.store = {}

    def get(self, key, default=None):
        """按键读取缓存值。"""
        return self.store.get(key, default)

    def set(self, key, value, timeout=None):
        """按键写入缓存值。"""
        self.store[key] = value

    def delete(self, key):
        """按键删除缓存值。"""
        self.store.pop(key, None)


def test_enable_without_node_access_denied():
    """无权节点时启用采样被拒绝，不下发节点命令。"""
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
    """无权节点时关闭采样被拒绝，不下发节点命令。"""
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
    """无权节点时下发采样配置被拒绝，不下发节点命令。"""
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
    """缺少进程启动时间的采样点被丢弃且类型校验报错。"""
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
    """类型化采样对象不接受未知字段。"""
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
    """非字典采样条目被静默丢弃，不中断整批写入。"""
    assert write_accelerator_process_batch(NODE_A, ["not-a-dict", 123, None]) == 0


def test_cross_plugin_telemetry_access_denied_when_super_table_not_in_allowlist():
    """清单未授权的超级表不允许跨插件查询遥测。"""
    TelemetryPortAdapter.reset()

    class _FakeClient:
        """返回空结果的假时序客户端。"""

        def query(self, sql):
            """返回空查询结果。"""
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
