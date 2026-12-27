"""磁盘健康时序族：降级写入、可读与字段可空语义。"""
from __future__ import annotations

import asyncio
from datetime import datetime, timezone as datetime_timezone

from django.test import TransactionTestCase

from src.apps.tdengine import fallback
from src.apps.tdengine.models import TelemetryNodeDiskHealth
from src.apps.tdengine.query import TDengineQuery


class DiskHealthFallbackTests(TransactionTestCase):
    """在降级模式（未配置 TDengine）下验证第 7 族的读写。

    用 ``TransactionTestCase`` 而不是 ``TestCase``：``asyncio.run`` 里的
    ``sync_to_async`` 会占用独立连接，与外层事务争同一个 SQLite 写锁。
    """

    def setUp(self) -> None:
        """初始化测试用节点 UUID 与固定采样时间。"""
        self.node_uuid = "11111111-2222-3333-4444-555555555555"
        self.ts = datetime(2026, 1, 2, 3, 4, 5, tzinfo=datetime_timezone.utc)

    def test_write_and_query_roundtrip(self) -> None:
        """验证磁盘健康降级写入后可按时间窗口查询回读。"""
        fallback.write_disk_health_batch(
            node_uuid=self.node_uuid,
            samples=[{
                "device_fingerprint": "a" * 32,
                "temperature_c": 41,
                "wear_level_percent": 7,
                "power_on_hours": 12345,
                "reallocated_sectors": 0,
                "status_code": 1,
            }],
            timestamp=self.ts,
        )
        ts_ms = int(self.ts.timestamp() * 1000)
        rows = fallback.query_disk_health(self.node_uuid, ts_ms - 1000, ts_ms + 1000)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["temperature_c"], 41)
        self.assertEqual(rows[0]["wear_level_percent"], 7)
        self.assertEqual(rows[0]["status_code"], 1)

    def test_missing_metrics_stay_null_not_zero(self) -> None:
        """验证缺失的磁盘健康指标保存为 NULL 而非 0。"""
        fallback.write_disk_health_batch(
            node_uuid=self.node_uuid,
            samples=[{"device_fingerprint": "b" * 32, "temperature_c": None}],
            timestamp=self.ts,
        )
        row = TelemetryNodeDiskHealth.objects.get(node_uuid=self.node_uuid)
        self.assertIsNone(row.temperature_c)
        self.assertIsNone(row.wear_level_percent)
        self.assertIsNone(row.power_on_hours)

    def test_same_device_same_ts_is_idempotent(self) -> None:
        """验证同一设备在同一采样时间戳重复写入保持幂等。"""
        for _ in range(2):
            fallback.write_disk_health_batch(
                node_uuid=self.node_uuid,
                samples=[{"device_fingerprint": "c" * 32, "temperature_c": 40}],
                timestamp=self.ts,
            )
        self.assertEqual(TelemetryNodeDiskHealth.objects.filter(node_uuid=self.node_uuid).count(), 1)

    def test_sample_without_fingerprint_skipped(self) -> None:
        """验证缺少设备指纹的样本会被跳过。"""
        fallback.write_disk_health_batch(
            node_uuid=self.node_uuid,
            samples=[{"temperature_c": 40}],
            timestamp=self.ts,
        )
        self.assertEqual(TelemetryNodeDiskHealth.objects.count(), 0)

    def test_query_family_writes_to_fallback_when_degraded(self) -> None:
        """验证降级模式下门面接口将磁盘健康采样写入降级表。"""
        asyncio.run(TDengineQuery.write_disk_health_samples(
            self.node_uuid,
            [{
                "device_fingerprint": "d" * 32,
                "temperature_c": 39,
                "wear_level_percent": 2,
                "power_on_hours": 100,
                "reallocated_sectors": 1,
                "status_code": 2,
            }],
            self.ts,
        ))
        row = TelemetryNodeDiskHealth.objects.get(node_uuid=self.node_uuid)
        self.assertEqual(row.temperature_c, 39)
        self.assertEqual(row.status_code, 2)

    def test_empty_samples_is_noop(self) -> None:
        """验证空采样列表直接成功返回且不写库。"""
        self.assertTrue(asyncio.run(
            TDengineQuery.write_disk_health_samples(self.node_uuid, [], self.ts)
        ))
        self.assertEqual(TelemetryNodeDiskHealth.objects.count(), 0)
