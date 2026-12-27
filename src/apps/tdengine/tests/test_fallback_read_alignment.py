"""P1-5 降级读面对齐测试。

焦点：TDengine 未配置（use_fallback）时——
- 大屏趋势数据从主库降级表读出（st_node_usage / st_node_network 口径）；
- 插件遥测查询面 6 族全量走降级读取（此前仅 2 族），
  不支持的主库无等价形态（聚合/比较过滤/缺节点限定）明确抛错而非读 TDengine；
- st_node_accelerator_process 降级读取补齐（此前无降级读函数）。
"""
from __future__ import annotations

import pytest
from django.test import TransactionTestCase

from src.apps.tdengine import degradation, fallback
from src.apps.tdengine.models import (
    TelemetryAcceleratorProcess,
    TelemetryCpuCoreUsage,
    TelemetryNetworkUsage,
    TelemetryNodeUsage,
)
from src.util.cache_keys import CACHE_KEY_TDENGINE_DEGRADED

NODE_UUID = 'aaaa1111-2222-3333-4444-555555555555'
TS_MIN = 1_799_000_000_000
TS_MAX = 1_799_001_000_000


def _seed_fallback_rows(ts: int = TS_MIN):
    """造降级表样本：1 节点 usage/cpu_core/network + 1 条按进程加速器。

    Args:
        ts: 样本毫秒时间戳。
    """
    TelemetryNodeUsage.objects.create(
        node_uuid=NODE_UUID, ts=ts, cpu_usage=37, memory_used=2048,
        swap_used=0, disk_io_read=1024, disk_io_write=2048,
        loadavg_1m=1.1, loadavg_5m=0.8, loadavg_15m=0.5,
    )
    TelemetryCpuCoreUsage.objects.create(
        node_uuid=NODE_UUID, ts=ts, core_index=0, usage=41.0)
    TelemetryNetworkUsage.objects.create(
        node_uuid=NODE_UUID, ts=ts, port_name='eth0',
        bytes_sent=100, bytes_recv=200,
    )
    TelemetryAcceleratorProcess.objects.create(
        node_uuid=NODE_UUID, accelerator_id='gpu0', pid=42,
        process_start_time_ns=999, ts=ts, container_id='host',
        gpu_mem_used_bytes=100, sm_util_pct=10.0,
    )


class FallbackReadAlignmentTests(TransactionTestCase):
    """未配置模式下 6 族降级读取 + 大屏/插件读面对齐。"""

    def setUp(self):
        """清空降级表样本并删除降级状态缓存键。"""
        for model in (
            TelemetryNodeUsage, TelemetryCpuCoreUsage, TelemetryNetworkUsage,
            TelemetryAcceleratorProcess,
        ):
            model.objects.all().delete()
        node_base_info_cache_key = CACHE_KEY_TDENGINE_DEGRADED
        from django.core.cache import cache

        cache.delete(node_base_info_cache_key)

    def tearDown(self):
        """清理降级状态缓存键。"""
        from django.core.cache import cache

        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
        super().tearDown()

    def test_screen_trend_data_reads_from_fallback(self):
        """大屏趋势在降级模式下从主库降级表取数而非 TDengine。"""
        from django.utils import timezone

        recent_ts = int(timezone.now().timestamp() * 1000) - 30_000
        _seed_fallback_rows(ts=recent_ts)
        from src.apps.node_manager.models import Node, Node_BaseInfo
        node = Node.objects.create(
            uuid=NODE_UUID, name='screen-degraded-node',
            token_hash=f'th_{NODE_UUID.replace("-", "")}',
            token_salt='salt_screen',
        )
        Node_BaseInfo.objects.create(node=node, online=True)

        from django.core.cache import cache

        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
        with patch_degradation_unconfigured():
            from src.apps.screen.utils import screen_data

            trend = screen_data.get_trend_data()

        self.assertIn('cpu_trend', trend)
        cpu_series = trend['cpu_trend']['series']
        # 降级表有该节点样本时，趋势必须读出非空序列且值正确。
        self.assertTrue(cpu_series, '降级模式下 cpu 趋势应为空序列')
        self.assertIn(37, [v for v in cpu_series[0]['values'] if v is not None])
        net_series = trend['network_trend']['series']
        self.assertTrue(net_series)

    def test_fallback_multi_queries_shape(self):
        """多节点窗口查询行形含 node_uuid 且按节点过滤。"""
        _seed_fallback_rows()
        rows = fallback.query_node_usage_multi([NODE_UUID], TS_MIN - 1, TS_MAX)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['node_uuid'], NODE_UUID)
        self.assertEqual(rows[0]['cpu_usage'], 37)
        # 别的节点查不到
        self.assertEqual(
            fallback.query_node_usage_multi(['nonexistent-node'], TS_MIN, TS_MAX), [])
        cores = fallback.query_cpu_core_multi([NODE_UUID], TS_MIN, TS_MAX)
        self.assertEqual(cores[0]['core_index'], 0)
        nets = fallback.query_network_multi([NODE_UUID], TS_MIN, TS_MAX)
        self.assertEqual(nets[0]['port_name'], 'eth0')
        proc = fallback.query_accelerator_process(NODE_UUID, TS_MIN, TS_MAX)
        self.assertEqual(proc[0]['pid'], 42)


class _PatchUnconfigured:
    """将 TDengine 临时切换为未配置降级模式的上下文管理器。"""

    def __enter__(self):
        """进入上下文并屏蔽 TDengine 启用状态及降级键。

        Returns:
            上下文管理器实例本身。
        """
        self._patcher = pytest.MonkeyPatch()
        self._patcher.setattr(
            degradation, 'is_tdengine_enabled', lambda: False, raising=False)
        from django.core.cache import cache

        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
        return self

    def __exit__(self, *exc):
        """退出上下文并撤销 MonkeyPatch 补丁。

        Args:
            *exc: 异常三元组。

        Returns:
            恒为 False，不吞掉异常。
        """
        self._patcher.undo()
        return False


def patch_degradation_unconfigured():
    """创建模拟 TDengine 未配置的上下文管理器。

    Returns:
        ``_PatchUnconfigured`` 实例。
    """
    return _PatchUnconfigured()


@pytest.fixture
def t_cfg():
    """TDengine 未配置（走降级表）的测试上下文。"""
    with _PatchUnconfigured():
        yield


@pytest.mark.django_db(transaction=True)
class TestPluginTelemetryFallbackRead:
    """插件遥测查询面 6 族降级读取（此前仅 st_plugin_metric/st_node_accelerator）。"""

    def _adapter(self):
        """构造声明了全部 6 族超级表读取权限的适配器。

        Returns:
            ``TelemetryPortAdapter`` 测试实例。
        """
        from src.apps.plugin.core.port_adapters import TelemetryPortAdapter
        from src.apps.plugin.ports.telemetry import TelemetryAccessSpec

        TelemetryPortAdapter.reset()
        return TelemetryPortAdapter(
            client=None,
            manifest_lookup=lambda plugin_id: tuple(
                TelemetryAccessSpec(
                    super_table=table,
                    scope='all_nodes' if table == 'st_node_accelerator' else 'all_nodes',
                )
                for table in (
                    'st_node_usage', 'st_node_cpu_core', 'st_node_network',
                    'st_node_accelerator', 'st_node_accelerator_process',
                    'st_plugin_metric',
                )
            ),
        )

    def _actor(self):
        """构造超级管理员调用主体上下文。

        Returns:
            ``ActorContext`` 测试实例。
        """
        from src.apps.plugin.ports.command import ActorContext

        return ActorContext(user_id=1, is_superuser=True)

    def _range(self):
        """构造覆盖测试样本的时间范围。

        Returns:
            ``TelemetryTimeRange`` 实例。
        """
        from src.apps.plugin.ports.telemetry import TelemetryTimeRange

        return TelemetryTimeRange(
            start_ts=TS_MIN // 1000, end_ts=TS_MAX // 1000)

    def test_usage_cpu_core_network_fallback_read(self, t_cfg):
        """落表的 usage/cpu_core/network 三族降级读取返回数据行。

        Args:
            t_cfg: TDengine 未配置上下文 fixture。
        """
        _seed_fallback_rows()
        from src.apps.plugin.ports.telemetry import TelemetryFilter

        adapter = self._adapter()
        node_eq = TelemetryFilter(field='node_uuid', op='eq', value=NODE_UUID)
        try:
            usage_rows = adapter.query(
                plugin_id='metrics-reader', actor_context=self._actor(),
                super_table='st_node_usage', filters=(node_eq,),
                time_range=self._range(),
            )
            assert len(usage_rows) == 1
            values = dict(usage_rows[0].values)
            assert values['cpu_usage'] == 37

            core_rows = adapter.query(
                plugin_id='metrics-reader', actor_context=self._actor(),
                super_table='st_node_cpu_core', filters=(node_eq,),
                time_range=self._range(),
            )
            assert len(core_rows) == 1
            assert dict(core_rows[0].values)['usage'] == 41.0

            net_rows = adapter.query(
                plugin_id='metrics-reader', actor_context=self._actor(),
                super_table='st_node_network', filters=(node_eq,),
                time_range=self._range(),
            )
            assert len(net_rows) == 1
            assert dict(net_rows[0].values)['bytes_sent'] == 100
        finally:
            from src.apps.plugin.core.port_adapters import TelemetryPortAdapter

            TelemetryPortAdapter.reset()

    def test_accelerator_process_fallback_read(self, t_cfg):
        """st_node_accelerator_process 降级读取（此前无降级读函数）。

        Args:
            t_cfg: TDengine 未配置上下文 fixture。
        """
        _seed_fallback_rows()
        from src.apps.plugin.ports.telemetry import TelemetryFilter

        adapter = self._adapter()
        try:
            rows = adapter.query(
                plugin_id='metrics-reader', actor_context=self._actor(),
                super_table='st_node_accelerator_process',
                filters=(TelemetryFilter(field='node_uuid', op='eq', value=NODE_UUID),),
                time_range=self._range(),
            )
            assert len(rows) == 1
            tags = dict(rows[0].tags)
            values = dict(rows[0].values)
            # accelerator_id / pid / container_id 属标签字段（同 TDengine tags）。
            assert tags['accelerator_id'] == 'gpu0'
            assert tags['pid'] == 42
            assert tags['node_uuid'] == NODE_UUID
            assert values['sm_util_pct'] == 10.0
        finally:
            from src.apps.plugin.core.port_adapters import TelemetryPortAdapter

            TelemetryPortAdapter.reset()

    def test_fallback_rejects_aggregation_and_unknown_op(self, t_cfg):
        """主库无等价形态：聚合 / 比较过滤明确抛错而非读 TDengine 或假数据。

        Args:
            t_cfg: TDengine 未配置上下文 fixture。
        """
        _seed_fallback_rows()
        from src.apps.plugin.ports.telemetry import (
            TelemetryAggregation,
            TelemetryFilter,
        )

        adapter = self._adapter()
        try:
            with pytest.raises(RuntimeError, match='不支持.*聚合'):
                adapter.query(
                    plugin_id='metrics-reader', actor_context=self._actor(),
                    super_table='st_node_usage',
                    filters=(TelemetryFilter(field='node_uuid', op='eq', value=NODE_UUID),),
                    time_range=self._range(),
                    aggregation=TelemetryAggregation(function='avg'),
                )
            with pytest.raises(RuntimeError, match='仅支持等值/集合过滤'):
                adapter.query(
                    plugin_id='metrics-reader', actor_context=self._actor(),
                    super_table='st_node_usage',
                    filters=(TelemetryFilter(field='cpu_usage', op='ge', value=1),),
                    time_range=self._range(),
                )
            with pytest.raises(RuntimeError, match='node_uuid'):
                # all_nodes 作用域查 st_node_usage 缺节点限定：基数无界，拒绝。
                adapter.query(
                    plugin_id='metrics-reader', actor_context=self._actor(),
                    super_table='st_node_usage', filters=(),
                    time_range=self._range(),
                )
        finally:
            from src.apps.plugin.core.port_adapters import TelemetryPortAdapter

            TelemetryPortAdapter.reset()
