"""遥测 ingestion 性能测试"""
import time
import pytest
from django.test import TestCase

from src.apps.node_manager.services.telemetry_schemas import (
    parse_telemetry_payload, TelemetryPayload, CpuData, MemoryData, SwapData,
    DiskData, IoData, NetworkData, NetworkInterface, LoadavgData,
)


@pytest.mark.integration
class TelemetryIngestionTest(TestCase):
    """遥测数据解析性能测试"""

    def _make_valid_payload(self) -> dict:
        """构造一条覆盖全部六族遥测的合法 payload。"""
        return {
            "cpu": {"usage": 45.2, "core_usage": [40.1, 50.3]},
            "memory": {"total": 8192, "used": 4096},
            "swap": {"total": 2048, "used": 512},
            "disk": {
                "partition_list": [{"device": "/dev/sda1", "mount_point": "/", "total": 100, "used": 50}],
                "io": {"read_bytes": 1024, "write_bytes": 2048},
            },
            "network": {
                "io": {
                    "eth0": {"bytes_sent": 1000, "bytes_recv": 2000},
                    "eth1": {"bytes_sent": 500, "bytes_recv": 800},
                }
            },
            "loadavg": [1.0, 0.8, 0.5],
        }

    @pytest.mark.django_db
    def test_parse_validates_quickly(self):
        """解析单条 payload P95 < 20ms"""
        data = self._make_valid_payload()
        times = []
        for _ in range(100):
            start = time.monotonic()
            payload, errors = parse_telemetry_payload(data)
            elapsed_ms = (time.monotonic() - start) * 1000
            times.append(elapsed_ms)

        times.sort()
        p95 = times[94]  # 第 95 百分位
        self.assertLess(p95, 20, f"P95 解析耗时 {p95:.2f}ms 超过 20ms 阈值")
        self.assertEqual(len(times), 100)

    @pytest.mark.django_db
    def test_parse_returns_no_errors_for_valid_payload(self):
        """合法 payload 解析无错误"""
        data = self._make_valid_payload()
        payload, errors = parse_telemetry_payload(data)
        self.assertEqual(errors, [])
        self.assertIsNotNone(payload)
        self.assertIsInstance(payload, TelemetryPayload)
        self.assertEqual([interface.name for interface in payload.network.io], ["eth0", "eth1"])
        self.assertEqual(payload.loadavg.load5, 0.8)

    @pytest.mark.django_db
    def test_parse_rejects_invalid_cpu_range(self):
        """CPU 超出范围被拒绝"""
        data = self._make_valid_payload()
        data["cpu"]["usage"] = 150.0
        payload, errors = parse_telemetry_payload(data)
        self.assertTrue(any("cpu.usage" in e and "超出范围" in e for e in errors))

    @pytest.mark.django_db
    def test_parse_rejects_negative_memory(self):
        """负内存值被拒绝"""
        data = self._make_valid_payload()
        data["memory"]["used"] = -100
        payload, errors = parse_telemetry_payload(data)
        self.assertTrue(any("memory.used" in e and "不能为负" in e for e in errors))
