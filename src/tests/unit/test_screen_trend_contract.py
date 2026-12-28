"""大屏趋势聚合契约测试。

这些聚合函数直接产出前端图表所需的序列结构，字段名属于对外契约：
`labels` 加 `series[{name, values, color, area}]`。测试同时覆盖空数据、
多节点、缺失值与抽样上限，避免契约回归成某个图表库的专有形状。
"""
from __future__ import annotations

from src.apps.screen.utils import screen_data


def _row(ts_ms: int, **fields) -> dict:
    """构造一行 TDengine 聚合结果。"""
    return {'ts': ts_ms, **fields}


class TestAggregateTrend:
    """通用多节点趋势聚合。"""

    def test_returns_neutral_series_contract(self):
        """输出必须使用中性 series 契约，不含任何图表库专有字段。"""
        rows = [
            _row(1_700_000_000_000, node_uuid='aaaa_bbbb', cpu_usage=12.5),
            _row(1_700_000_060_000, node_uuid='aaaa_bbbb', cpu_usage=30.0),
        ]

        result = screen_data._aggregate_trend(
            rows, 'cpu_usage', ['aaaa-bbbb'], {'aaaa-bbbb': 'node-a'},
        )

        assert set(result) == {'labels', 'series'}
        assert len(result['series']) == 1
        series = result['series'][0]
        assert set(series) == {'name', 'values', 'color', 'area'}
        assert series['name'] == 'node-a'
        assert series['values'] == [12.5, 30.0]
        assert isinstance(series['color'], str)
        assert isinstance(series['area'], bool)

    def test_ignores_chartjs_vocabulary(self):
        """聚合结果不得再出现 borderColor / tension / pointRadius 等字段。"""
        rows = [_row(1_700_000_000_000, node_uuid='aaaa_bbbb', cpu_usage=10)]

        result = screen_data._aggregate_trend(rows, 'cpu_usage', ['aaaa-bbbb'], {})

        for series in result['series']:
            for forbidden in ('borderColor', 'backgroundColor', 'tension', 'pointRadius', 'borderWidth', 'label', 'data'):
                assert forbidden not in series

    def test_includes_one_series_per_node(self):
        """每个有数据的节点各占一条序列。"""
        rows = [
            _row(1_700_000_000_000, node_uuid='node_a', cpu_usage=10),
            _row(1_700_000_000_000, node_uuid='node_b', cpu_usage=20),
        ]

        result = screen_data._aggregate_trend(
            rows, 'cpu_usage', ['node-a', 'node-b'], {'node-a': 'A', 'node-b': 'B'},
        )

        assert [series['name'] for series in result['series']] == ['A', 'B']

    def test_pads_missing_node_samples_with_null(self):
        """节点在某些时间点没有采样时用 null 占位，而不是丢弃整个时间点。"""
        rows = [
            _row(1_700_000_000_000, node_uuid='node_a', cpu_usage=10),
            _row(1_700_000_060_000, node_uuid='node_b', cpu_usage=20),
        ]

        result = screen_data._aggregate_trend(
            rows, 'cpu_usage', ['node-a', 'node-b'], {'node-a': 'A', 'node-b': 'B'},
        )

        assert len(result['labels']) == 2
        assert result['series'][0]['values'][1] is None
        assert result['series'][1]['values'][0] is None

    def test_returns_empty_contract_for_no_rows(self):
        """没有数据时返回空 labels 与空 series。"""
        assert screen_data._aggregate_trend([], 'cpu_usage', [], {}) == {'labels': [], 'series': []}

    def test_samples_labels_beyond_thirty_points(self):
        """标签超过 30 个时抽样，避免前端一次绘制过多刻度。"""
        rows = [
            _row(1_700_000_000_000 + index * 60_000, node_uuid='node_a', cpu_usage=index)
            for index in range(60)
        ]

        result = screen_data._aggregate_trend(rows, 'cpu_usage', ['node-a'], {})

        assert len(result['labels']) <= 30

    def test_skips_nodes_absent_from_rows(self):
        """请求了但没有数据的节点不产生空序列。"""
        rows = [_row(1_700_000_000_000, node_uuid='node_a', cpu_usage=10)]

        result = screen_data._aggregate_trend(rows, 'cpu_usage', ['node-a', 'node-b'], {})

        assert len(result['series']) == 1


class TestAggregateLoadTrend:
    """负载趋势聚合。"""

    def test_returns_three_neutral_series(self):
        """1/5/15 分钟三条序列，字段为中性名称。"""
        rows = [_row(1_700_000_000_000, node_uuid='node_a', loadavg_1m=1, loadavg_5m=2, loadavg_15m=3)]

        result = screen_data._aggregate_load_trend(rows, ['node-a'], {})

        assert len(result['series']) == 3
        assert [series['name'] for series in result['series']] == ['1分钟', '5分钟', '15分钟']
        for series in result['series']:
            assert set(series) == {'name', 'values', 'color', 'area'}

    def test_returns_empty_contract_for_no_rows(self):
        """没有数据时返回空 labels 与空 series。"""
        assert screen_data._aggregate_load_trend([], [], {}) == {'labels': [], 'series': []}


class TestAggregateIoAndNetTrend:
    """磁盘 IO 与网络趋势聚合。"""

    def test_io_trend_reports_megabytes(self):
        """磁盘读写按 MB 换算，保留两位小数。"""
        rows = [_row(1_700_000_000_000, node_uuid='node_a', disk_io_read=2 * 1024 * 1024, disk_io_write=1024 * 1024)]

        result = screen_data._aggregate_io_trend(rows, ['node-a'], {})

        assert result['series'][0]['values'] == [2.0]
        assert result['series'][1]['values'] == [1.0]

    def test_net_trend_sums_across_nodes(self):
        """网络趋势按时间点汇总所有节点的收发量。"""
        rows = [
            _row(1_700_000_000_000, node_uuid='node_a', bytes_sent=1024 * 1024, bytes_recv=2 * 1024 * 1024),
            _row(1_700_000_000_000, node_uuid='node_b', bytes_sent=1024 * 1024, bytes_recv=0),
        ]

        result = screen_data._aggregate_net_trend(rows, ['node-a', 'node-b'], {})

        assert result['series'][0]['values'] == [2.0]
        assert result['series'][1]['values'] == [2.0]

    def test_empty_contracts(self):
        """IO 与网络趋势无数据时均返回空契约。"""
        assert screen_data._aggregate_io_trend([], [], {}) == {'labels': [], 'series': []}
        assert screen_data._aggregate_net_trend([], [], {}) == {'labels': [], 'series': []}


class TestEmptyTrendFallback:
    """TDengine 不可用时的降级形状。"""

    def test_empty_trend_uses_series_contract(self):
        """降级值也必须是 series 契约，前端不需要第二套解析分支。"""
        empty = screen_data._empty_trend()

        assert set(empty) == {'cpu_trend', 'memory_trend', 'load_trend', 'disk_io_trend', 'network_trend'}
        for chart in empty.values():
            assert chart == {'labels': [], 'series': []}

    def test_failed_query_degrades_to_empty_series(self):
        """查询失败时聚合结果为可渲染形状，而不是抛出异常。"""
        assert screen_data._aggregate_trend([], 'cpu_usage', [], {}) == {'labels': [], 'series': []}
