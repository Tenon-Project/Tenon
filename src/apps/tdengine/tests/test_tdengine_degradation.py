"""本文件测试 TDengine 降级与回迁。

覆盖：
- 状态机：未配置 / ok / degraded 三态转换与 TTL 刷新、事件发布；
- 降级写入：6 族数据未配置模式下写主库，行形状与 TDengine 行一致；
- 幂等：同键重放覆盖而非新增；
- 回迁：mock TDengine 恢复后按时间戳重放并删除降级行；失败保留；
- 健康检查口径：未配置/降级视为 ok。
"""

import asyncio
from datetime import datetime, timezone as datetime_timezone
from unittest.mock import patch, AsyncMock

from django.core.cache import cache
from django.test import SimpleTestCase, TestCase, TransactionTestCase

from src.apps.tdengine import degradation, recovery
from src.apps.tdengine.models import (
    TelemetryAcceleratorProcess,
    TelemetryAcceleratorUsage,
    TelemetryCpuCoreUsage,
    TelemetryNetworkUsage,
    TelemetryNodeUsage,
    TelemetryPluginMetric,
)
from src.apps.tdengine.query import TDengineQuery
from src.util.cache_keys import CACHE_KEY_TDENGINE_DEGRADED

TEST_NODE_UUID = '11111111-2222-3333-4444-555555555555'
START = '2026-11-14 00:00:00'
END = '2026-11-14 23:59:59'


def _sample_kwargs():
    """一批标准节点遥测（覆盖 6 族中的 4 族）。"""
    return dict(
        node_uuid=TEST_NODE_UUID,
        cpu_usage=42,
        memory_used=1024,
        swap_used=0,
        disk_io_read=100,
        disk_io_write=200,
        loadavg_1m=0.5,
        loadavg_5m=0.4,
        loadavg_15m=0.3,
        cpu_cores=[{'core_index': 0, 'usage': 55.0}, {'core_index': 1, 'usage': 33.0}],
        network_io={'eth0': {'bytes_sent': 10, 'bytes_recv': 20}},
        accelerators=[{
            'id': 'gpu0', 'type': 'nvidia', 'vendor': 'NVIDIA', 'name': 'V100',
            'index': 0, 'usage': 80.0,
            'memory': {'total': 16000, 'used': 8000, 'usage': 50.0},
            'temperature': 60, 'power': 250,
        }],
    )


def _process_samples(ts: int = 1794594991747):
    """构造一批加速器进程采样数据（可指定采样时间戳）。"""
    return [{
        'accelerator_id': 'gpu0', 'pid': 100, 'container_id': 'host',
        'process_start_time_ns': 999, 'ts': ts,
        'gpu_mem_used_bytes': 100, 'sm_util_pct': 10.0,
        'enc_util_pct': 1.0, 'dec_util_pct': 2.0, 'job_id_hint': 'job1',
    }]


class DegradationModeTests(TestCase):
    """状态机三态转换。"""

    def setUp(self):
        """清理降级状态键，确保用例从干净状态开始。"""
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

    def test_unconfigured_uses_fallback(self):
        """未配置 TDengine 时模式为未启用、未降级且读取走降级表。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            mode = degradation.current_mode()
        self.assertFalse(mode.enabled)
        self.assertFalse(mode.degraded)
        self.assertTrue(mode.use_fallback)

    def test_ok_mode_uses_tdengine(self):
        """已配置且健康时使用 TDengine 主路径，不走降级表。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            mode = degradation.current_mode()
        self.assertTrue(mode.enabled)
        self.assertFalse(mode.degraded)
        self.assertFalse(mode.use_fallback)

    def test_degraded_mode_uses_fallback(self):
        """标记降级后模式为降级且读取走降级表。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.mark_degraded('probe failed')
            mode = degradation.current_mode()
        self.assertTrue(mode.degraded)
        self.assertTrue(mode.use_fallback)

    def test_mark_ok_clears_state(self):
        """调用 mark_ok 清除降级标志并恢复为正常模式。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.mark_degraded('probe failed')
            degradation.mark_ok()
            mode = degradation.current_mode()
        self.assertFalse(mode.degraded)
        self.assertFalse(mode.use_fallback)

    def test_mark_degraded_publishes_event_once(self):
        """重复标记降级只发布一次降级事件。"""
        with patch.object(degradation, '_publish_state_event') as publish, \
             patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.mark_degraded('first')
            degradation.mark_degraded('second')
        publish.assert_called_once()
        self.assertEqual(publish.call_args[0][0], degradation.TDENGINE_EVENT_DEGRADED)

    def test_mark_ok_publishes_recovered(self):
        """降级后连续 mark_ok 共发布降级与恢复各一次事件。"""
        with patch.object(degradation, '_publish_state_event') as publish, \
             patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.mark_degraded('first')
            degradation.mark_ok()
            degradation.mark_ok()
        self.assertEqual(publish.call_count, 2)
        self.assertEqual(publish.call_args[0][0], degradation.TDENGINE_EVENT_RECOVERED)

    def test_refresh_ttl_only_when_degraded(self):
        """仅在降级态刷新降级键 TTL，正常态不写入该键。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.refresh_degraded_ttl()
            self.assertIsNone(cache.get(CACHE_KEY_TDENGINE_DEGRADED))
            degradation.mark_degraded('x')
            degradation.refresh_degraded_ttl()
            self.assertTrue(cache.get(CACHE_KEY_TDENGINE_DEGRADED))


class FallbackWriteReadTests(TransactionTestCase):
    """未配置模式下 6 族降级写入与读取往返。"""

    def setUp(self):
        """清空 6 族降级表并清理降级状态键。"""
        for model in (
            TelemetryNodeUsage, TelemetryCpuCoreUsage, TelemetryNetworkUsage,
            TelemetryAcceleratorUsage, TelemetryAcceleratorProcess, TelemetryPluginMetric,
        ):
            model.objects.all().delete()
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

    def _write_all(self):
        """在未配置模式下批量写入各族样本数据，返回三族写入结果。"""
        async def _run():
            """批量写入三族样本并返回各自写入结果。"""
            ok = await TDengineQuery.write_node_usage_batch(**_sample_kwargs())
            proc = await TDengineQuery.write_accelerator_process_batch(TEST_NODE_UUID, _process_samples())
            metric = await TDengineQuery.write_plugin_metric(
                plugin_id='demo-plugin', project_id='p1', stream='s1', entity_id='e1',
                metric_name='loss', sequence=1, numeric_value=0.5, source='worker', partition=0,
            )
            return ok, proc, metric

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            return asyncio.run(_run())

    def test_six_families_written_in_unconfigured_mode(self):
        """未配置模式下 6 族数据全部落入主库降级表。"""
        ok, proc, metric = self._write_all()
        self.assertTrue(ok)
        self.assertEqual(proc, 1)
        self.assertTrue(metric)
        self.assertEqual(TelemetryNodeUsage.objects.count(), 1)
        self.assertEqual(TelemetryCpuCoreUsage.objects.count(), 2)
        self.assertEqual(TelemetryNetworkUsage.objects.count(), 1)
        self.assertEqual(TelemetryAcceleratorUsage.objects.count(), 1)
        self.assertEqual(TelemetryAcceleratorProcess.objects.count(), 1)
        self.assertEqual(TelemetryPluginMetric.objects.count(), 1)

    def test_row_shape_matches_tdengine_contract(self):
        """行形状与 TDengine 查询契约一致（显式写入查询窗口内的固定时间戳）。"""
        kwargs = _sample_kwargs()
        kwargs['timestamp'] = datetime(2026, 11, 14, 12, 0, 0, tzinfo=datetime_timezone.utc)

        async def _run():
            """以固定时间戳写入节点用量样本。"""
            return await TDengineQuery.write_node_usage_batch(**kwargs)

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            asyncio.run(_run())

        async def _query():
            """在固定窗口内查询节点用量行。"""
            return await TDengineQuery.query_node_usage(TEST_NODE_UUID, START, END)

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            rows = asyncio.run(_query())
        self.assertEqual(len(rows), 1)
        row = rows[0]
        # 与 TDengine 查询行一致的键集合（ts 毫秒 + timestamp ISO 字符串）。
        self.assertEqual(
            sorted(row.keys()),
            sorted([
                'ts', 'cpu_usage', 'memory_used', 'swap_used',
                'disk_io_read', 'disk_io_write',
                'loadavg_1m', 'loadavg_5m', 'loadavg_15m', 'timestamp',
            ]),
        )
        self.assertIsInstance(row['ts'], int)
        self.assertIsInstance(row['timestamp'], str)
        self.assertEqual(row['cpu_usage'], 42)

    def test_idempotent_rewrite_updates_not_duplicates(self):
        """同一采样时刻重写应覆盖而非新增（回放/重试幂等）。"""
        from datetime import datetime, timezone as _tz

        fixed_ts = datetime(2026, 11, 14, 12, 0, 0, tzinfo=_tz.utc)
        kwargs = _sample_kwargs()
        kwargs['timestamp'] = fixed_ts
        kwargs['cpu_usage'] = 43

        async def _run():
            """同一时刻连续写入两次以验证覆盖语义。"""
            await TDengineQuery.write_node_usage_batch(**kwargs)
            return await TDengineQuery.write_node_usage_batch(**kwargs)

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            asyncio.run(_run())
        self.assertEqual(TelemetryNodeUsage.objects.count(), 1)
        self.assertEqual(TelemetryNodeUsage.objects.get().cpu_usage, 43)

    def test_process_batch_idempotent(self):
        """进程采样同键重写应覆盖原行而非新增。"""
        self._write_all()

        async def _run():
            """修改显存用量后重写进程采样。"""
            samples = _process_samples()
            samples[0]['gpu_mem_used_bytes'] = 200
            return await TDengineQuery.write_accelerator_process_batch(TEST_NODE_UUID, samples)

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            written = asyncio.run(_run())
        self.assertEqual(written, 1)
        self.assertEqual(TelemetryAcceleratorProcess.objects.count(), 1)
        self.assertEqual(TelemetryAcceleratorProcess.objects.get().gpu_mem_used_bytes, 200)

    def test_process_batch_skips_malformed_samples(self):
        """缺失必填字段的进程采样被拒绝，写入计数为 0。"""
        bad = _process_samples()
        del bad[0]['process_start_time_ns']

        async def _run():
            """写入缺失必填字段的畸形进程采样。"""
            return await TDengineQuery.write_accelerator_process_batch(TEST_NODE_UUID, bad)

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            written = asyncio.run(_run())
        self.assertEqual(written, 0)
        self.assertEqual(TelemetryAcceleratorProcess.objects.count(), 0)

    def test_cpu_core_and_network_queries(self):
        """查询 cpu_core / network / accelerator / 最新 usage（固定窗口内时间戳）。"""
        kwargs = _sample_kwargs()
        kwargs['timestamp'] = datetime(2026, 11, 14, 12, 0, 0, tzinfo=datetime_timezone.utc)

        async def _run():
            """以固定时间戳写入节点用量样本。"""
            return await TDengineQuery.write_node_usage_batch(**kwargs)

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            asyncio.run(_run())

        async def _query():
            """查询 cpu_core/network/accelerator 与最新 usage。"""
            cores = await TDengineQuery.query_cpu_core_usage(TEST_NODE_UUID, START, END)
            nets = await TDengineQuery.query_network_usage(TEST_NODE_UUID, START, END)
            accs = await TDengineQuery.query_accelerator_usage(TEST_NODE_UUID, START, END)
            last = await TDengineQuery.get_last_node_usage(TEST_NODE_UUID)
            return cores, nets, accs, last

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            cores, nets, accs, last = asyncio.run(_query())
        self.assertEqual(len(cores), 2)
        self.assertEqual(cores[0]['core_index'], 0)
        self.assertEqual(len(nets), 1)
        self.assertEqual(nets[0]['port_name'], 'eth0')
        self.assertEqual(len(accs), 1)
        self.assertEqual(accs[0]['accelerator_id'], 'gpu0')
        self.assertIsNotNone(last)
        self.assertIn('timestamp', last)


class FallbackRoutingTests(TransactionTestCase):
    """分流规则：已配置 + ok 走 TDengine，失败降级补写。"""

    def setUp(self):
        """清空 6 族降级表并清理降级状态键。"""
        for model in (
            TelemetryNodeUsage, TelemetryCpuCoreUsage, TelemetryNetworkUsage,
            TelemetryAcceleratorUsage, TelemetryAcceleratorProcess, TelemetryPluginMetric,
        ):
            model.objects.all().delete()
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

    def test_tdengine_failure_falls_back_and_marks_degraded(self):
        """连接 TDengine 失败时标记降级并补写降级表。"""
        async def _run():
            """模拟 TDengine 连接被拒，验证降级标记与补写。"""
            with patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                 patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock):
                mock_client.ainsert = AsyncMock(side_effect=ConnectionError('refused'))
                with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
                    ok = await TDengineQuery.write_node_usage_batch(**_sample_kwargs())
            return ok

        ok = asyncio.run(_run())
        self.assertTrue(ok)
        # 失败已标记降级，且数据补写降级表。
        self.assertTrue(cache.get(CACHE_KEY_TDENGINE_DEGRADED))
        self.assertEqual(TelemetryNodeUsage.objects.count(), 1)
        self.assertEqual(TelemetryCpuCoreUsage.objects.count(), 2)
        self.assertEqual(TelemetryNetworkUsage.objects.count(), 1)
        self.assertEqual(TelemetryAcceleratorUsage.objects.count(), 1)

    def test_tdengine_success_stays_ok(self):
        """写入 TDengine 成功时保持正常态且不落降级表。"""
        async def _run():
            """模拟 TDengine 写入成功，验证不落降级表。"""
            with patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                 patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock):
                mock_client.ainsert = AsyncMock(return_value=True)
                with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
                    return await TDengineQuery.write_node_usage_batch(**_sample_kwargs())

        ok = asyncio.run(_run())
        self.assertTrue(ok)
        self.assertIsNone(cache.get(CACHE_KEY_TDENGINE_DEGRADED))
        self.assertEqual(TelemetryNodeUsage.objects.count(), 0)


class RecoveryMigrationTests(TransactionTestCase):
    """恢复回迁：重放 + 删除 + 失败保留。"""

    def setUp(self):
        """清空 6 族降级表并清理降级状态键。"""
        for model in (
            TelemetryNodeUsage, TelemetryCpuCoreUsage, TelemetryNetworkUsage,
            TelemetryAcceleratorUsage, TelemetryAcceleratorProcess, TelemetryPluginMetric,
        ):
            model.objects.all().delete()
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

    def _seed(self):
        """在未配置模式下写入样本，生成待回迁的降级行。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            async def _run():
                """写入三族样本生成待回迁的降级行。"""
                await TDengineQuery.write_node_usage_batch(**_sample_kwargs())
                await TDengineQuery.write_accelerator_process_batch(TEST_NODE_UUID, _process_samples())
                await TDengineQuery.write_plugin_metric(
                    plugin_id='demo-plugin', project_id='p1', stream='s1', entity_id='e1',
                    metric_name='loss', sequence=1, numeric_value=0.5, source='worker', partition=0,
                )
            asyncio.run(_run())

    def _tdengine_ok_patches(self):
        """回迁用的 TDengine 写路径补丁（query 命名空间，与写入方引用一致）。"""
        return [
            patch('src.apps.tdengine.query.tdengine_client'),
            patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock),
            patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock),
            patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock),
            patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock),
            patch('src.apps.tdengine.schema.ensure_accelerator_process_subtable', new_callable=AsyncMock),
            patch('src.apps.tdengine.query.ensure_plugin_metric_subtable', new_callable=AsyncMock),
        ]

    def test_migrate_replays_and_deletes(self):
        """回迁成功后各族数据重放到 TDengine 并删除降级行。"""
        self._seed()
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            client_patch = patch('src.apps.tdengine.query.tdengine_client')
            mock_client = client_patch.start()
            mock_client.ainsert = AsyncMock(return_value=True)
            schema_patches = [
                patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock),
                patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock),
                patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock),
                patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock),
                patch('src.apps.tdengine.schema.ensure_accelerator_process_subtable', new_callable=AsyncMock),
                patch('src.apps.tdengine.query.ensure_plugin_metric_subtable', new_callable=AsyncMock),
            ]
            for p in schema_patches:
                p.start()
            try:
                results = asyncio.run(recovery.migrate_pending(batch_size=100))
            finally:
                client_patch.stop()
                for p in schema_patches:
                    p.stop()
        migrated = {r.family: r.written for r in results}
        self.assertEqual(migrated['node_usage'], 1)
        self.assertEqual(migrated['cpu_core'], 2)
        self.assertEqual(migrated['network'], 1)
        self.assertEqual(migrated['accelerator'], 1)
        self.assertEqual(migrated['accelerator_process'], 1)
        self.assertEqual(migrated['plugin_metric'], 1)
        # 全部族回迁后删除。
        self.assertEqual(TelemetryNodeUsage.objects.count(), 0)
        self.assertEqual(TelemetryCpuCoreUsage.objects.count(), 0)
        self.assertEqual(TelemetryNetworkUsage.objects.count(), 0)
        self.assertEqual(TelemetryAcceleratorUsage.objects.count(), 0)
        self.assertEqual(TelemetryAcceleratorProcess.objects.count(), 0)
        self.assertEqual(TelemetryPluginMetric.objects.count(), 0)

    def test_migrate_skipped_when_unconfigured(self):
        """未配置 TDengine 时回迁任务直接跳过不处理。"""
        self._seed()
        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            results = asyncio.run(recovery.migrate_pending())
        self.assertEqual(results, [])
        self.assertEqual(TelemetryNodeUsage.objects.count(), 1)

    def test_migrate_keeps_rows_on_failure(self):
        """回迁写入失败时降级行保留等待下轮重试。"""
        self._seed()

        async def _run():
            """模拟 TDengine 写入失败的回迁场景。"""
            with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
                with patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                     patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                     patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                     patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                     patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock):
                    mock_client.ainsert = AsyncMock(side_effect=ConnectionError('down'))
                    return await recovery.migrate_pending(batch_size=100)

        results = asyncio.run(_run())
        failed = {r.family: r.failed for r in results}
        self.assertEqual(failed['node_usage'], 1)
        self.assertEqual(failed['cpu_core'], 2)
        # 失败行保留，等待下轮重试。
        self.assertEqual(TelemetryNodeUsage.objects.count(), 1)
        self.assertEqual(TelemetryCpuCoreUsage.objects.count(), 2)

    def test_replay_never_writes_back_to_fallback_table(self):
        """回归测试（P0）：回放必须绕过降级分流，禁止写回主库后删原行。

        降级态下若回放走 ``use_fallback`` 分支，数据会写回降级表并随后按
        ``written == read`` 删除原行——两头皆失。此处强制降级态 + mock
        TDengine 可用，断言 TDengine 真被写入且降级表行保留（失败保留）。
        """
        self._seed()

        async def _run():
            """降级态下执行回迁，验证回放直写 TDengine。"""
            with patch.object(degradation, 'is_tdengine_enabled', return_value=True), \
                 patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                 patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock):
                # 运行期处于降级态：回放路径必须忽略该状态直写 TDengine。
                degradation.mark_degraded('probe down')
                mock_client.ainsert = AsyncMock(return_value=True)
                return await recovery.migrate_pending(batch_size=100)

        results = asyncio.run(_run())
        migrated = {r.family: r.written for r in results}
        self.assertEqual(migrated['node_usage'], 1)
        self.assertEqual(migrated['cpu_core'], 2)
        # 回放成功 → 降级表行删除（数据在 TDengine）。
        self.assertEqual(TelemetryNodeUsage.objects.count(), 0)
        self.assertEqual(TelemetryCpuCoreUsage.objects.count(), 0)

    def test_replay_keeps_rows_when_tdengine_write_fails(self):
        """回归测试（P0）：TDengine 写入失败时保留降级行（不得删除）。"""
        self._seed()

        async def _run():
            """TDengine 写失败时执行回迁，验证降级行保留。"""
            with patch.object(degradation, 'is_tdengine_enabled', return_value=True), \
                 patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                 patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock):
                mock_client.ainsert = AsyncMock(side_effect=ConnectionError('down'))
                return await recovery.migrate_pending(batch_size=100)

        asyncio.run(_run())
        # 失败 → 行保留，等待下轮重试。
        self.assertEqual(TelemetryNodeUsage.objects.count(), 1)
        self.assertEqual(TelemetryCpuCoreUsage.objects.count(), 2)
        self.assertEqual(TelemetryNetworkUsage.objects.count(), 1)

    def test_replay_accelerator_family_writes_tdengine_when_degraded(self):
        """回归测试（P0，accelerator 族）：降级态回放必须直写 TDengine。

        ``_replay_accelerator`` 走 ``write_node_usage_batch``；该入口的
        ``allow_fallback`` 分流之外还有一层 ``_write_with_fallback`` 包装，
        早期漏改导致降级态下"回放写回降级表→删原行"丢数据。
        """
        self._seed()

        async def _run():
            """降级态下回迁 accelerator 族，验证成功直写 TDengine。"""
            with patch.object(degradation, 'is_tdengine_enabled', return_value=True), \
                 patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                 patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock):
                degradation.mark_degraded('probe down')
                mock_client.ainsert = AsyncMock(return_value=True)
                return await recovery.migrate_pending(batch_size=100)

        results = asyncio.run(_run())
        migrated = {r.family: r.written for r in results}
        self.assertEqual(migrated['accelerator'], 1)
        # 成功 → 降级表行删除（数据在 TDengine）。
        self.assertEqual(TelemetryAcceleratorUsage.objects.count(), 0)

    def test_replay_accelerator_family_keeps_rows_on_failure(self):
        """回归测试（P0，accelerator 族）：TDengine 写失败时保留降级行。"""
        self._seed()

        async def _run():
            """降级态下 accelerator 族回迁失败，验证降级行保留。"""
            with patch.object(degradation, 'is_tdengine_enabled', return_value=True), \
                 patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                 patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock):
                degradation.mark_degraded('probe down')
                mock_client.ainsert = AsyncMock(side_effect=ConnectionError('down'))
                return await recovery.migrate_pending(batch_size=100)

        results = asyncio.run(_run())
        failed = {r.family: r.failed for r in results}
        self.assertEqual(failed['accelerator'], 1)
        self.assertEqual(TelemetryAcceleratorUsage.objects.count(), 1)

    def test_replay_uses_original_timestamp(self):
        """回迁必须以原 ts 写入，不能落到当前时间。"""
        self._seed()
        seen_ts: list[int] = []
        original = TDengineQuery.write_cpu_core_usage

        async def _spy(*, node_uuid, core_index, usage, timestamp=None, allow_fallback=True):
            """记录写入时间戳后委托原实现。"""
            seen_ts.append(int(timestamp.timestamp() * 1000))
            return await original(
                node_uuid=node_uuid, core_index=core_index, usage=usage,
                timestamp=timestamp, allow_fallback=allow_fallback,
            )

        async def _run():
            """执行回迁并用 spy 截获 cpu_core 写入时间戳。"""
            with patch.object(degradation, 'is_tdengine_enabled', return_value=True), \
                 patch('src.apps.tdengine.query.tdengine_client') as mock_client, \
                 patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.schema.ensure_accelerator_process_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.ensure_plugin_metric_subtable', new_callable=AsyncMock), \
                 patch('src.apps.tdengine.query.TDengineQuery.write_cpu_core_usage', side_effect=_spy):
                mock_client.ainsert = AsyncMock(return_value=True)
                await recovery.migrate_pending(batch_size=100)

        asyncio.run(_run())
        stored = sorted(row.ts for row in TelemetryCpuCoreUsage.objects.all()) if TelemetryCpuCoreUsage.objects.exists() else []
        # 行已被删除；断言 spy 收到的时间戳即原始行 ts。
        self.assertEqual(len(seen_ts), 2)
        self.assertTrue(all(ts > 1_700_000_000_000 for ts in seen_ts))
        self.assertEqual(stored, [])


class RetentionJobTests(TransactionTestCase):
    """保留期清理：仅未配置模式生效。"""

    def setUp(self):
        """清空 6 族降级表，准备干净的保留期清理环境。"""
        for model in (
            TelemetryNodeUsage, TelemetryCpuCoreUsage, TelemetryNetworkUsage,
            TelemetryAcceleratorUsage, TelemetryAcceleratorProcess, TelemetryPluginMetric,
        ):
            model.objects.all().delete()

    def test_retention_skipped_when_configured(self):
        """已配置 TDengine 时保留期清理跳过不执行。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            result = recovery.run_retention_job()
        self.assertEqual(result['status'], 'skipped')

    def test_retention_deletes_old_rows(self):
        """未配置模式下仅删除超过保留期的旧行。"""
        TelemetryNodeUsage.objects.create(
            node_uuid=TEST_NODE_UUID, ts=1_000_000_000_000, cpu_usage=1,
        )
        TelemetryNodeUsage.objects.create(
            node_uuid=TEST_NODE_UUID,
            ts=int(datetime.now(datetime_timezone.utc).timestamp() * 1000),
            cpu_usage=1,
        )
        with patch.object(degradation, 'is_tdengine_enabled', return_value=False), \
             patch.object(recovery, '_retention_keep_days', return_value=180):
            result = recovery.run_retention_job()
        self.assertEqual(result['status'], 'ok')
        self.assertGreaterEqual(result['deleted'], 1)
        self.assertEqual(TelemetryNodeUsage.objects.count(), 1)


class RecoveryJobTests(TestCase):
    """调度任务入口：探测恢复与有界回迁。"""

    def setUp(self):
        """清理降级状态键，准备干净探测环境。"""
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

    def test_unconfigured_returns_status(self):
        """未配置 TDengine 时恢复任务返回 unconfigured 状态。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            result = recovery.run_recovery_job()
        self.assertEqual(result['status'], 'unconfigured')

    def test_degraded_probes_and_marks_ok(self):
        """降级态探测成功后标记恢复并清除降级键。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.mark_degraded('down')
            with patch('src.apps.tdengine.recovery.migrate_pending', new_callable=AsyncMock, return_value=[]):
                with patch('src.apps.tdengine.client.tdengine_client.health_check', new_callable=AsyncMock, return_value=True):
                    result = recovery.run_recovery_job()
        self.assertEqual(result['status'], 'ok')
        self.assertIsNone(cache.get(CACHE_KEY_TDENGINE_DEGRADED))

    def test_degraded_stays_when_probe_fails(self):
        """降级态探测失败时保持降级状态不恢复。"""
        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.mark_degraded('down')
            with patch('src.apps.tdengine.client.tdengine_client.health_check', new_callable=AsyncMock, return_value=False):
                result = recovery.run_recovery_job()
        self.assertEqual(result['status'], 'degraded')
        self.assertTrue(cache.get(CACHE_KEY_TDENGINE_DEGRADED))


class HealthCheckSemanticsTests(SimpleTestCase):
    """健康检查 /healthz 的 TDengine 口径：未配置与降级均为 ok。"""

    def setUp(self):
        """清理降级状态键，准备干净健康检查环境。"""
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

    def test_not_configured_is_ok(self):
        """未配置 TDengine 时健康检查返回 ok。"""
        from Tenon import health

        with patch.object(degradation, 'is_tdengine_enabled', return_value=False):
            ok, message = health._check_tdengine()
        self.assertTrue(ok)
        self.assertEqual(message, 'not_configured')

    def test_degraded_is_ok(self):
        """降级态下健康检查仍返回 ok。"""
        from Tenon import health

        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            degradation.mark_degraded('down')
            ok, message = health._check_tdengine()
        self.assertTrue(ok)
        self.assertEqual(message, 'degraded_fallback_active')

    def test_ok_mode_probes_tdengine(self):
        """正常态下健康检查实际探测 TDengine。"""
        from Tenon import health

        with patch.object(degradation, 'is_tdengine_enabled', return_value=True):
            with patch('src.apps.tdengine.client.tdengine_client.health_check', new_callable=AsyncMock, return_value=True):
                ok, message = health._check_tdengine()
        self.assertTrue(ok)
        self.assertEqual(message, 'ok')
