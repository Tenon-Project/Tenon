"""TDengine 主库降级查询桶降采样与存在性探针测试。"""
from __future__ import annotations

import asyncio

from django.test import TransactionTestCase, override_settings

from src.apps.tdengine import fallback
from src.apps.tdengine.models import (
    TelemetryAcceleratorUsage,
    TelemetryCpuCoreUsage,
    TelemetryNetworkUsage,
    TelemetryNodeUsage,
)
from src.apps.tdengine.query import TDengineQuery

NODE_UUID = "cccc1111-2222-3333-4444-555555555555"


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    TDENGINE={"URL": "", "USER": "root", "PASSWORD": "x", "DATABASE": "tenon", "KEEP_DAYS": 180},
)
class FallbackDownsamplingTests(TransactionTestCase):
    """验证降级表查询的桶降采样聚合与存在性探针行为。"""

    def test_fallback_bucket_downsampling_averages_per_bucket_across_all_families(self) -> None:
        """验证全部遥测族在 5 分钟时间桶内按均值降采样。"""
        base = 1_700_000_100_000  # 显式对齐到 300_000ms（5 分钟）桶边界
        bucket_ms = 300_000
        b0 = (base // bucket_ms) * bucket_ms
        b1 = b0 + bucket_ms

        for ts, cpu, mem in ((b0 + 5_000, 20, 1000), (b0 + 10_000, 40, 3000), (b1 + 5_000, 80, 5000)):
            TelemetryNodeUsage.objects.create(
                node_uuid=NODE_UUID, ts=ts, cpu_usage=cpu, memory_used=mem,
                swap_used=0, disk_io_read=100, disk_io_write=200,
                loadavg_1m=1.0, loadavg_5m=2.0, loadavg_15m=3.0,
            )
            TelemetryCpuCoreUsage.objects.create(node_uuid=NODE_UUID, ts=ts, core_index=0, usage=float(cpu))
            TelemetryNetworkUsage.objects.create(
                node_uuid=NODE_UUID, ts=ts, port_name="eth0", bytes_sent=cpu * 10, bytes_recv=cpu * 20,
            )
            TelemetryAcceleratorUsage.objects.create(
                node_uuid=NODE_UUID, ts=ts, accelerator_id="gpu0", accelerator_type="GPU",
                vendor="NVIDIA", name="A100", device_index=0, usage=float(cpu),
                memory_total=8192, memory_used=mem, memory_usage=float(cpu),
                temperature=50.0, power=100.0,
            )

        self.assertTrue(fallback.has_fallback_rows(TelemetryNodeUsage, node_uuid=NODE_UUID, start_ms=b0, end_ms=b1 + 60_000))
        self.assertFalse(fallback.has_fallback_rows(TelemetryNodeUsage, node_uuid=NODE_UUID, start_ms=b1 + 60_000, end_ms=b1 + 120_000))

        # 24 小时跨度会选用 5m (300_000ms) 桶降采样，3 条原始记录聚合成 2 个桶点
        records = asyncio.run(TDengineQuery.query_performance_record(
            node_uuid=NODE_UUID,
            start_time=b0,
            end_time=b0 + 24 * 3600_000,
            device="_all",
            processor_count=4,
            memory_total=8192,
        ))
        self.assertEqual(len(records), 2)
        self.assertEqual(records[0]["cpu_usage"], 30)
        self.assertEqual(records[0]["memory_used"], 2000)
        self.assertEqual(records[0]["cpu_cores_usage"], [{"core": 0, "usage": 30.0}])
        self.assertEqual(records[0]["network_usage"], [{"name": "eth0", "bytes_sent": 300, "bytes_recv": 600}])
        self.assertEqual(records[0]["accelerator_usage"][0]["usage"], 30.0)
        self.assertEqual(records[0]["accelerator_usage"][0]["memory"]["used"], 2000)
        self.assertEqual(records[1]["cpu_usage"], 80)
        self.assertEqual(records[1]["memory_used"], 5000)
