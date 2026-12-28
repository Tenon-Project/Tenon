"""PerProcessGpuTelemetryPort Protobuf、签名策略与降级表契约测试。"""
from __future__ import annotations

from src.apps.node_manager.workers.telemetry_fallback import FALLBACK_TABLE_HANDLERS
from src.gen.tenon_proto.method_policy import METHOD_POLICIES
from src.gen.tenon_proto.tenon.node.v1 import process_pb2


def test_configure_per_proc_gpu_is_signed_rpc() -> None:
    """验证按进程 GPU 遥测配置方法要求关键级签名且请求字段齐备。"""
    assert METHOD_POLICIES["/tenon.node.v1.ProcessService/ConfigurePerProcGpu"].critical is True
    fields = set(process_pb2.ConfigurePerProcGpuRequest.DESCRIPTOR.fields_by_name)
    assert {"mode", "enabled", "sample_interval_seconds", "batch_seconds", "max_samples_per_batch"}.issubset(fields)


def test_per_proc_gpu_fallback_table_handler_registered() -> None:
    """验证按进程加速器采样的降级表处理器已注册。"""
    assert "st_node_accelerator_process" in FALLBACK_TABLE_HANDLERS
