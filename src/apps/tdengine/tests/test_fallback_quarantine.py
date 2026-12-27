"""TDengine 降级 poison 行隔离测试。"""
from __future__ import annotations

import asyncio
from unittest.mock import AsyncMock, patch

import pytest
from django.test import TransactionTestCase

from src.apps.tdengine import fallback, recovery
from src.apps.tdengine.models import (
    TelemetryFallbackQuarantine,
    TelemetryNetworkUsage,
)

NODE_UUID = 'bbbb1111-2222-3333-4444-555555555555'
TS_BASE = 1_799_100_000_000


class TestFallbackQuarantine(TransactionTestCase):
    """不可回迁行必须移入隔离表，不能阻塞合法行。"""

    def setUp(self) -> None:
        """清空网络降级表与隔离表，确保用例相互独立。"""
        TelemetryNetworkUsage.objects.all().delete()
        TelemetryFallbackQuarantine.objects.all().delete()

    def test_invalid_network_row_is_quarantined_and_valid_row_migrates(self):
        """ts=0/空网卡名行被隔离，同批合法行仍成功回迁。"""
        poison = TelemetryNetworkUsage.objects.create(
            node_uuid=NODE_UUID, ts=0, port_name='',
            bytes_sent=1, bytes_recv=2,
        )
        poison_id = poison.pk
        TelemetryNetworkUsage.objects.create(
            node_uuid=NODE_UUID, ts=TS_BASE, port_name='eth0',
            bytes_sent=3, bytes_recv=4,
        )

        async def fake_write(**kwargs):
            """模拟 TDengine 写入成功。

            Args:
                **kwargs: 写入关键字参数。

            Returns:
                恒为 True。
            """
            return True

        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_network_usage',
            side_effect=fake_write,
        ), patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10))

        network_result = next(item for item in results if item.family == 'network')
        assert network_result.written == 1
        assert network_result.quarantined == 1
        assert network_result.failed == 0
        assert not TelemetryNetworkUsage.objects.filter(node_uuid=NODE_UUID).exists()
        quarantined = TelemetryFallbackQuarantine.objects.get(
            family='network', source_pk=poison_id,
        )
        assert quarantined.reason == 'invalid_ts'
        assert quarantined.payload['port_name'] == ''
        assert quarantined.payload['ts'] == 0

    def test_invalid_node_uuid_is_quarantined(self):
        """非空但不是 UUID 的节点标识也不能永久卡住回迁。"""
        row = TelemetryNetworkUsage.objects.create(
            node_uuid='not-a-uuid', ts=TS_BASE, port_name='eth0',
            bytes_sent=1, bytes_recv=2,
        )

        with patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10))

        network_result = next(item for item in results if item.family == 'network')
        assert network_result.quarantined == 1
        assert network_result.failed == 0
        assert not TelemetryNetworkUsage.objects.filter(pk=row.pk).exists()
        quarantined = TelemetryFallbackQuarantine.objects.get(
            family='network', source_pk=row.pk,
        )
        assert quarantined.reason == 'invalid_node_uuid'
        assert quarantined.payload['node_uuid'] == 'not-a-uuid'

    def test_dry_run_does_not_quarantine(self):
        """dry-run 只统计，不得删除或隔离任何降级行。"""
        TelemetryNetworkUsage.objects.create(
            node_uuid=NODE_UUID, ts=0, port_name='',
            bytes_sent=1, bytes_recv=2,
        )

        with patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10, dry_run=True))

        assert results
        assert TelemetryNetworkUsage.objects.filter(node_uuid=NODE_UUID).count() == 1
        assert not TelemetryFallbackQuarantine.objects.exists()

    def test_quarantine_does_not_delete_a_row_updated_after_it_was_fetched(self):
        """隔离前被同一采样键覆盖的新值必须保留。"""
        stale = TelemetryNetworkUsage.objects.create(
            node_uuid=NODE_UUID, ts=0, port_name='',
            bytes_sent=1, bytes_recv=2,
        )
        TelemetryNetworkUsage.objects.filter(pk=stale.pk).update(bytes_sent=99)

        quarantined = fallback.quarantine_rows(
            TelemetryNetworkUsage,
            'network',
            [(stale, 'invalid_ts')],
        )

        assert quarantined == 0
        assert TelemetryNetworkUsage.objects.get(pk=stale.pk).bytes_sent == 99
        assert not TelemetryFallbackQuarantine.objects.exists()

    def test_run_recovery_job_reports_quarantined_as_partial(self):
        """隔离成功但未回迁的行必须让任务状态变为 partial 并返回数量。"""
        results = [recovery.FamilyMigrationResult('network', 2, 1, 0, 1)]

        with patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ), patch(
            'src.apps.tdengine.recovery.recover_batch',
            new=AsyncMock(return_value=results),
        ):
            outcome = recovery.run_recovery_job()

        assert outcome['status'] == 'partial'
        assert outcome['migrated'] == {'network': 1}
        assert outcome['quarantined'] == {'network': 1}
        assert outcome['failed'] == {}
