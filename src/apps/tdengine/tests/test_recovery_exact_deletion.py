"""TDengine 降级表回迁的精确性测试。

背景（真实数据丢失缺陷，由独立审查在真容器复现）：

旧 ``migrate_pending`` 用「成功条数」去切前缀作为删除列表：

.. code-block:: python

    ids = [row.id for row in rows[:written]]   # 缺陷示例

``written`` 是**成功条数**而不是成功行的 id 集合。只要批次里出现「成功 -
失败 - 成功」这种交错，前缀就会错位：失败的 pending 行被删掉（数据永久
消失），成功的行却留在表里（下轮再回放一次，产生重复）。

本文件锁定修正后的契约：**按成功行的 id 精确删除**，失败行必须保留。

覆盖：
- 交错成败时只删成功行、保留失败行；
- 全部成功时全部删除；
- 全部失败时一行都不删；
- 各族回放器返回的是 id 列表而不是计数；
- 回放失败抛异常时整批保留。
"""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest
from django.test import TransactionTestCase

from src.apps.tdengine import fallback, recovery
from src.apps.tdengine.models import (
    TelemetryCpuCoreUsage,
    TelemetryFallbackQuarantine,
    TelemetryNetworkUsage,
    TelemetryNodeUsage,
)
from src.apps.tdengine.exceptions import TDengineConnectionError

NODE_UUID = 'aaaa1111-2222-3333-4444-555555555555'
TS_BASE = 1_799_000_000_000


def _seed_usage(count: int) -> list[int]:
    """造 count 行降级 usage，返回其 id 列表（按 ts 升序）。

    Args:
        count: 待创建的降级行数量。

    Returns:
        按时间戳升序排列的降级行 ID 列表。
    """
    TelemetryNodeUsage.objects.all().delete()
    for index in range(count):
        TelemetryNodeUsage.objects.create(
            node_uuid=NODE_UUID, ts=TS_BASE + index * 1000,
            cpu_usage=10 + index, memory_used=1, swap_used=0,
            disk_io_read=0, disk_io_write=0,
            loadavg_1m=0.0, loadavg_5m=0.0, loadavg_15m=0.0,
        )
    return list(
        fallback.pending_batch(TelemetryNodeUsage, count).values_list('id', flat=True),
    )


@pytest.mark.django_db
class TestReplayReturnsIds:
    """各族回放器必须返回成功行 id 列表（而非计数）。"""

    def test_node_usage_replay_returns_ids(self):
        """成功行返回 id，失败行不出现在结果里。"""
        ids = _seed_usage(3)
        sequence = iter([True, False, True])

        async def fake_write(*args, **kwargs):
            """按预置序列模拟交错写入结果。

            Args:
                *args: 位置参数。
                **kwargs: 关键字参数。

            Returns:
                序列中的下一个布尔结果。
            """
            return next(sequence)

        rows = list(fallback.pending_batch(TelemetryNodeUsage, 10))
        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_node_usage',
            side_effect=fake_write,
        ):
            result = asyncio.run(recovery._replay_node_usage_batch(rows))

        assert result == [ids[0], ids[2]], '必须返回成功行 id，跳过失败行'
        assert isinstance(result, list)
        TelemetryNodeUsage.objects.all().delete()

    def test_cpu_core_replay_returns_ids(self):
        """每核 CPU 回放同样返回 id 列表。"""
        TelemetryCpuCoreUsage.objects.all().delete()
        for index in range(2):
            TelemetryCpuCoreUsage.objects.create(
                node_uuid=NODE_UUID, ts=TS_BASE + index * 1000,
                core_index=index, usage=50.0,
            )
        ids = list(
            fallback.pending_batch(TelemetryCpuCoreUsage, 10).values_list('id', flat=True),
        )
        rows = list(fallback.pending_batch(TelemetryCpuCoreUsage, 10))

        async def fake_write(*args, **kwargs):
            """模拟每核 CPU 写入成功。

            Args:
                *args: 位置参数。
                **kwargs: 关键字参数。

            Returns:
                恒为 True。
            """
            return True

        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_cpu_core_usage',
            side_effect=fake_write,
        ):
            result = asyncio.run(recovery._replay_cpu_core(rows))

        assert result == ids
        TelemetryCpuCoreUsage.objects.all().delete()

    def test_network_replay_returns_ids(self):
        """网卡流量回放返回 id 列表。"""
        TelemetryNetworkUsage.objects.all().delete()
        TelemetryNetworkUsage.objects.create(
            node_uuid=NODE_UUID, ts=TS_BASE, port_name='eth0',
            bytes_sent=1, bytes_recv=2,
        )
        rows = list(fallback.pending_batch(TelemetryNetworkUsage, 10))
        expected = [rows[0].id]

        async def fake_write(*args, **kwargs):
            """模拟网卡流量写入成功。

            Args:
                *args: 位置参数。
                **kwargs: 关键字参数。

            Returns:
                恒为 True。
            """
            return True

        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_network_usage',
            side_effect=fake_write,
        ):
            result = asyncio.run(recovery._replay_network(rows))

        assert result == expected
        TelemetryNetworkUsage.objects.all().delete()


class TestMigratePendingExactDeletion(TransactionTestCase):
    """``migrate_pending`` 必须按 id 精确删除成功行。"""

    def tearDown(self):
        """清理节点使用率降级表。"""
        TelemetryNodeUsage.objects.all().delete()
        super().tearDown()

    @pytest.mark.django_db
    def test_interleaved_success_failure_keeps_failed_row(self):
        """「成功 - 失败 - 成功」：只删两个成功行，失败行必须保留。

        这是本轮 P0 的核心回归锁。旧实现会删 ``rows[:2]``，即删掉
        [成功, 失败] 而留下 [成功]，导致失败行数据永久丢失 + 成功行重复回放。
        """
        ids = _seed_usage(3)
        sequence = iter([True, False, True])

        async def fake_write(*args, **kwargs):
            """按预置序列模拟交错写入成败。

            Args:
                *args: 位置参数。
                **kwargs: 关键字参数。

            Returns:
                序列中的下一个布尔结果。
            """
            return next(sequence)

        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_node_usage',
            side_effect=fake_write,
        ), patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10))

        remaining = list(
            TelemetryNodeUsage.objects.filter(id__in=ids).values_list('id', flat=True),
        )

        assert ids[1] in remaining, '失败行必须保留（否则数据永久丢失）'
        assert ids[0] not in remaining, '成功行必须删除'
        assert ids[2] not in remaining, '成功行必须删除'
        usage_result = next(r for r in results if r.family == 'node_usage')
        assert usage_result.read == 3
        assert usage_result.written == 2
        assert usage_result.failed == 1, 'failed 必须如实反映失败条数'

    def test_all_success_deletes_all(self):
        """全部成功 → 全部删除。"""
        ids = _seed_usage(3)

        async def fake_write(*args, **kwargs):
            """模拟节点使用率写入全部成功。

            Args:
                *args: 位置参数。
                **kwargs: 关键字参数。

            Returns:
                恒为 True。
            """
            return True

        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_node_usage',
            side_effect=fake_write,
        ), patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            asyncio.run(recovery.migrate_pending(batch_size=10))

        assert not TelemetryNodeUsage.objects.filter(id__in=ids).exists()

    def test_all_failed_keeps_everything(self):
        """全部失败 → 一行都不删。"""
        ids = _seed_usage(3)

        async def fake_write(*args, **kwargs):
            """模拟节点使用率写入全部失败。

            Args:
                *args: 位置参数。
                **kwargs: 关键字参数。

            Returns:
                恒为 False。
            """
            return False

        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_node_usage',
            side_effect=fake_write,
        ), patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10))

        remaining = list(
            TelemetryNodeUsage.objects.filter(id__in=ids).values_list('id', flat=True),
        )
        assert sorted(remaining) == sorted(ids)
        usage_result = next(r for r in results if r.family == 'node_usage')
        assert usage_result.written == 0
        assert usage_result.failed == 3

    def test_replay_exception_keeps_whole_batch(self):
        """回放整体抛异常（TDengine 再次不可用）→ 整批保留待下轮。"""
        ids = _seed_usage(2)

        async def boom(*args, **kwargs):
            """模拟 TDengine 再次断开连接。

            Args:
                *args: 位置参数。
                **kwargs: 关键字参数。

            Raises:
                TDengineConnectionError: 始终抛出连接中断异常。
            """
            raise TDengineConnectionError('down again')

        with patch(
            'src.apps.tdengine.recovery.TDengineQuery.write_node_usage',
            side_effect=boom,
        ), patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10))

        remaining = list(
            TelemetryNodeUsage.objects.filter(id__in=ids).values_list('id', flat=True),
        )
        assert sorted(remaining) == sorted(ids)
        usage_result = next(r for r in results if r.family == 'node_usage')
        assert usage_result.written == 0
        assert usage_result.failed == 2

    def test_unconfigured_mode_does_nothing(self):
        """未配置 TDengine（主库常驻模式）不执行回迁。"""
        ids = _seed_usage(2)
        with patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=False,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10))

        assert results == []
        assert TelemetryNodeUsage.objects.filter(id__in=ids).count() == 2


class TestBatchFailureRowIsolation(TransactionTestCase):
    """整批失败时必须逐行重放，单条坏数据不得阻塞同批合法行。"""

    def tearDown(self):
        """清理节点使用率降级表。"""
        TelemetryNodeUsage.objects.all().delete()
        super().tearDown()

    @pytest.mark.django_db
    def test_poison_row_does_not_block_valid_rows_in_same_batch(self):
        """同批存在非法 node_uuid 时，合法行仍必须被回迁并删除。

        真实场景：降级表里混入一条非 UUID 的 node_uuid，整批写入抛
        ``ValueError: 无效的 node_uuid 格式``。旧实现整批跳过，合法行连续
        多轮都被判失败、永久滞留。
        """
        valid_ids = _seed_usage(2)
        poison = TelemetryNodeUsage.objects.create(
            node_uuid='not-a-uuid', ts=TS_BASE + 99_000,
            cpu_usage=1, memory_used=1, swap_used=0,
            disk_io_read=0, disk_io_write=0,
            loadavg_1m=0.0, loadavg_5m=0.0, loadavg_15m=0.0,
        )

        async def batch_write(rows, *args, **kwargs):
            """模拟批内出现非法 UUID 时整批抛错的回放器。

            Args:
                rows: 待回放的降级行批次。
                *args: 额外位置参数。
                **kwargs: 额外关键字参数。

            Returns:
                成功回放的行 ID 列表。

            Raises:
                ValueError: 批次中包含非法 ``node_uuid``。
            """
            # 模拟真实回放器：批内只要有非法 node_uuid 就整批抛错。
            for row in rows:
                if not isinstance(row.node_uuid, str) or len(row.node_uuid) < 32:
                    raise ValueError(f'无效的 node_uuid 格式: {row.node_uuid}')
            return [row.id for row in rows]
        with patch.object(
            recovery, '_REPLAYERS', {'node_usage': batch_write},
        ), patch(
            'src.apps.tdengine.recovery.degradation.is_tdengine_enabled',
            return_value=True,
        ):
            results = asyncio.run(recovery.migrate_pending(batch_size=10))

        assert not TelemetryNodeUsage.objects.filter(id__in=valid_ids).exists(), (
            '合法行必须被回迁并删除，不得被同批坏行阻塞'
        )
        assert not TelemetryNodeUsage.objects.filter(id=poison.id).exists(), (
            '不可回迁的坏行必须转入隔离表，避免永久占据待回迁批次'
        )
        assert TelemetryFallbackQuarantine.objects.filter(
            family='node_usage',
            source_pk=poison.id,
            reason='invalid_node_uuid',
        ).exists(), (
            '隔离记录必须保留坏行快照与原因'
        )
        usage_result = next(r for r in results if r.family == 'node_usage')
        assert usage_result.written == 2
        assert usage_result.failed == 0
        assert usage_result.quarantined == 1
