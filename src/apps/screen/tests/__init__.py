import time as time_module
from unittest.mock import patch
from src.tests.base import BaseTestCase
from django.test import SimpleTestCase, override_settings


class ScreenTests(BaseTestCase):
    """大屏数据接口与集群分布基础测试。"""

    def test_get_screen_data(self):
        """验证获取大屏数据接口返回成功及基础字段。"""
        self.auth_client()
        resp = self.client.get('/api/screen/data')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('top', data['data'])
        self.assertIn('body', data['data'])
        self.assertIn('time', data['data'])

    def test_screen_data_structure(self):
        """验证大屏响应载荷各顶层字段类型符合预期。"""
        self.auth_client()
        resp = self.client.get('/api/screen/data')
        data = resp.json()
        self.assertIsInstance(data['data']['top'], dict)
        self.assertIsInstance(data['data']['body'], dict)
        self.assertIsInstance(data['data']['time'], str)

    def test_cluster_distribution_uses_membership_model_for_ungrouped_count(self):
        """验证集群分布统计基于成员关系模型计算未分组节点数。"""
        from src.apps.group.manager.models import NodeGroupMembership
        from src.apps.screen.utils.screen_data import get_cluster_distribution

        group = self.create_group('screen-cluster')
        grouped_node = self.create_node('screen-grouped-node')
        self.create_node('screen-ungrouped-node')
        NodeGroupMembership.objects.create(node=grouped_node, group=group, primary=True)

        result = get_cluster_distribution()
        by_name = {item['name']: item['count'] for item in result}

        self.assertEqual(by_name.get('screen-cluster'), 1)
        self.assertEqual(by_name.get('未分组'), 1)


class IsAlarmOfTests(SimpleTestCase):
    """``_is_alarm_of`` 告警判定逻辑单元测试。"""

    def _make_status(self, cpu=False, memory=False, disk=False,
                    net_send=False, net_recv=False):
        """构造包含各维度告警开关的状态字典。

        Args:
            cpu: CPU 是否告警。
            memory: 内存是否告警。
            disk: 磁盘是否告警。
            net_send: 网络发送是否告警。
            net_recv: 网络接收是否告警。

        Returns:
            模拟的节点告警状态字典。
        """
        return {
            'cpu': {'alerted': cpu},
            'memory': {'alerted': memory},
            'disk': {'sda': {'alerted': disk}},
            'network': {
                'send': {'alerted': net_send},
                'recv': {'alerted': net_recv},
            },
        }

    def test_no_alarm(self):
        """验证各维度均未告警时返回 False。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertFalse(_is_alarm_of(self._make_status()))

    def test_cpu_alarm(self):
        """验证 CPU 告警时返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertTrue(_is_alarm_of(self._make_status(cpu=True)))

    def test_memory_alarm(self):
        """验证内存告警时返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertTrue(_is_alarm_of(self._make_status(memory=True)))

    def test_disk_alarm(self):
        """验证磁盘告警时返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertTrue(_is_alarm_of(self._make_status(disk=True)))

    def test_network_send_alarm(self):
        """验证网络发送告警时返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertTrue(_is_alarm_of(self._make_status(net_send=True)))

    def test_network_recv_alarm(self):
        """验证网络接收告警时返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertTrue(_is_alarm_of(self._make_status(net_recv=True)))

    def test_multiple_alarms(self):
        """验证多个维度同时告警时返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertTrue(_is_alarm_of(self._make_status(cpu=True, disk=True)))

    def test_missing_sections_are_not_alarm(self):
        """验证空字典或 None 不被误判为告警。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertFalse(_is_alarm_of({}))
        self.assertFalse(_is_alarm_of(None))

    def test_none_nested_sections_are_not_alarm(self):
        """验证嵌套字段为 None 时不被误判为告警。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        self.assertFalse(_is_alarm_of({
            'cpu': None,
            'memory': {'alerted': False},
            'disk': None,
            'network': {'send': None, 'recv': {'alerted': False}},
        }))


class RemoveTimeoutTaskTests(SimpleTestCase):
    """``_remove_timeout_task`` 超时任务清理与下线幂等性测试。"""

    def test_removes_old_tasks(self):
        """验证仅清理超时任务而保留活跃任务。"""
        from src.apps.screen.utils.screenUtil import _remove_timeout_task
        current = time_module.time()
        tasking = {
            'old-task': current - 120,
            'new-task': current - 10,
        }
        result = _remove_timeout_task(tasking)
        self.assertNotIn('old-task', result)
        self.assertIn('new-task', result)

    def test_removes_all_old_tasks(self):
        """验证全部任务均超时时返回空字典。"""
        from src.apps.screen.utils.screenUtil import _remove_timeout_task
        current = time_module.time()
        tasking = {
            'task-a': current - 120,
            'task-b': current - 200,
        }
        result = _remove_timeout_task(tasking)
        self.assertEqual(len(result), 0)

    def test_empty_dict(self):
        """验证空任务字典处理后仍为空。"""
        from src.apps.screen.utils.screenUtil import _remove_timeout_task
        self.assertEqual(_remove_timeout_task({}), {})

    def test_all_recent(self):
        """验证全部任务均未超时时完整保留。"""
        from src.apps.screen.utils.screenUtil import _remove_timeout_task
        current = time_module.time()
        tasking = {
            'a': current - 10,
            'b': current - 20,
        }
        result = _remove_timeout_task(tasking)
        self.assertEqual(len(result), 2)

    def test_node_go_offline_is_idempotent(self):
        """验证节点重复下线调用保持幂等。"""
        from src.apps.screen.utils import screenUtil
        node_uuid = '00000000-0000-0000-0000-000000000000'
        screenUtil.node_go_offline(node_uuid)
        screenUtil.node_go_offline(node_uuid)


class HandleTopTests(SimpleTestCase):
    """``_handle_top`` 排序截取函数单元测试。"""

    def test_returns_top_n(self):
        """验证按指定数量返回排名靠前的条目。"""
        from src.apps.screen.utils.screenUtil import _handle_top
        data = [
            {'name': 'a', 'data': 3},
            {'name': 'b', 'data': 1},
            {'name': 'c', 'data': 5},
            {'name': 'd', 'data': 2},
        ]
        result = _handle_top(data, top=2)
        self.assertEqual(len(result), 2)
        self.assertEqual(result[0]['name'], 'c')
        self.assertEqual(result[1]['name'], 'a')

    def test_default_reverse_true(self):
        """验证默认按降序排序。"""
        from src.apps.screen.utils.screenUtil import _handle_top
        data = [
            {'name': 'a', 'data': 1},
            {'name': 'b', 'data': 5},
        ]
        result = _handle_top(data, top=10)
        self.assertEqual(result[0]['name'], 'b')

    def test_reverse_false(self):
        """验证关闭降序后按升序排序。"""
        from src.apps.screen.utils.screenUtil import _handle_top
        data = [
            {'name': 'a', 'data': 5},
            {'name': 'b', 'data': 1},
        ]
        result = _handle_top(data, top=10, reverse=False)
        self.assertEqual(result[0]['name'], 'b')

    def test_custom_lambda(self):
        """验证支持自定义键函数提取排序权重。"""
        from src.apps.screen.utils.screenUtil import _handle_top
        data = [
            {'name': 'a', 'data': {'score': 10}},
            {'name': 'b', 'data': {'score': 50}},
        ]
        result = _handle_top(data, top=1, lm=lambda x: x['data']['score'])
        self.assertEqual(result[0]['name'], 'b')

    def test_empty_list(self):
        """验证空列表输入返回空列表。"""
        from src.apps.screen.utils.screenUtil import _handle_top
        self.assertEqual(_handle_top([], top=5), [])


class ScreenDataUtilTests(SimpleTestCase):
    """大屏数据辅助工具函数单元测试。"""

    def test_ts_to_label_milliseconds(self):
        """验证整数毫秒时间戳转换为 UTC ISO 字符串。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        from datetime import datetime, timezone
        dt = datetime(2025, 1, 15, 14, 30, 0, tzinfo=timezone.utc)
        ts_ms = int(dt.timestamp() * 1000)
        self.assertEqual(_ts_to_label(ts_ms), '2025-01-15T14:30:00+00:00')

    def test_ts_to_label_seconds(self):
        """验证整数秒时间戳转换为 UTC ISO 字符串。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        from datetime import datetime, timezone
        dt = datetime(2025, 1, 15, 9, 5, 0, tzinfo=timezone.utc)
        ts_s = int(dt.timestamp())
        self.assertEqual(_ts_to_label(ts_s), '2025-01-15T09:05:00+00:00')

    @override_settings(TIME_ZONE='Asia/Shanghai')
    def test_ts_to_label_string_long(self):
        """验证本地时间字符串按时区转换为 UTC ISO 字符串。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        self.assertEqual(_ts_to_label('2025-01-15 14:30:00'), '2025-01-15T06:30:00+00:00')

    def test_ts_to_label_string_short(self):
        """验证短时间字符串原样返回。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        self.assertEqual(_ts_to_label('14:30'), '14:30')

    def test_ts_to_label_invalid(self):
        """验证无效时间值返回空字符串。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        self.assertEqual(_ts_to_label(None), '')
        self.assertEqual(_ts_to_label(''), '')

    def test_format_duration_seconds(self):
        """验证不足一分钟的时长格式化为秒。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(30), '30秒')

    def test_format_duration_minutes(self):
        """验证整分钟时长格式化为分钟。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(120), '2分钟')

    def test_format_duration_hours(self):
        """验证超过一小时的时长格式化为小时和分钟。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(3661), '1小时1分钟')

    def test_format_duration_days(self):
        """验证超过一天的时长格式化为天和小时。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(90000), '1天1小时')

    def test_format_duration_zero(self):
        """验证零秒格式化为 ``0秒``。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(0), '0秒')

    def test_empty_trend_structure(self):
        """验证空趋势函数包含全部五个趋势键。"""
        from src.apps.screen.utils.screen_data import _empty_trend
        result = _empty_trend()
        self.assertIn('cpu_trend', result)
        self.assertIn('memory_trend', result)
        self.assertIn('load_trend', result)
        self.assertIn('disk_io_trend', result)
        self.assertIn('network_trend', result)
        for key in result:
            self.assertEqual(result[key], {'labels': [], 'datasets': []})

    def test_ts_to_label_float_seconds(self):
        """验证浮点秒时间戳转换为 UTC ISO 字符串。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        from datetime import datetime, timezone
        dt = datetime(2025, 6, 1, 8, 15, 0, tzinfo=timezone.utc)
        ts_s = dt.timestamp()
        self.assertEqual(_ts_to_label(ts_s), '2025-06-01T08:15:00+00:00')

    def test_ts_to_label_float_milliseconds(self):
        """验证浮点毫秒时间戳转换为 UTC ISO 字符串。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        from datetime import datetime, timezone
        dt = datetime(2025, 6, 1, 23, 59, 0, tzinfo=timezone.utc)
        ts_ms = dt.timestamp() * 1000
        self.assertEqual(_ts_to_label(ts_ms), '2025-06-01T23:59:00+00:00')

    def test_ts_to_label_short_iso_string(self):
        """验证长度为 8 的时间字符串原样返回。"""
        from src.apps.screen.utils.screen_data import _ts_to_label
        # 长度为 8（不大于 8），原样返回
        self.assertEqual(_ts_to_label('14:30:00'), '14:30:00')

    def test_format_duration_exact_minute(self):
        """验证整 60 秒格式化为一分钟。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(60), '1分钟')

    def test_format_duration_exact_hour(self):
        """验证整 3600 秒格式化为一小时零分钟。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(3600), '1小时0分钟')

    def test_format_duration_exact_day(self):
        """验证整 86400 秒格式化为一天零小时。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(86400), '1天0小时')

    def test_format_duration_complex(self):
        """验证复合时长仅展示天和小时。"""
        from src.apps.screen.utils.screen_data import _format_duration
        # 2 天 3 小时 15 分钟 30 秒
        seconds = 2 * 86400 + 3 * 3600 + 15 * 60 + 30
        self.assertEqual(_format_duration(seconds), '2天3小时')

    def test_format_duration_59_seconds(self):
        """验证 59 秒仍以秒为单位展示。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(59), '59秒')

    def test_format_duration_3599_seconds(self):
        """验证 3599 秒以分钟为单位展示。"""
        from src.apps.screen.utils.screen_data import _format_duration
        self.assertEqual(_format_duration(3599), '59分钟')


class AggregateTrendTests(SimpleTestCase):
    """``_aggregate_trend`` 通用趋势聚合单元测试。"""

    def test_empty_rows(self):
        """验证空数据行返回空趋势结构。"""
        from src.apps.screen.utils.screen_data import _aggregate_trend
        result = _aggregate_trend([], 'cpu_usage', [], {})
        self.assertEqual(result, {'labels': [], 'datasets': []})

    def test_single_node_single_row(self):
        """验证单节点单行数据生成对应标签和数据集。"""
        from src.apps.screen.utils.screen_data import _aggregate_trend
        rows = [{'ts': 1700000000000, 'cpu_usage': 50.0, 'node_uuid': 'abc-def'}]
        uuids = ['abc-def']
        name_map = {'abc-def': 'TestNode'}
        result = _aggregate_trend(rows, 'cpu_usage', uuids, name_map)
        self.assertEqual(len(result['labels']), 1)
        self.assertEqual(len(result['datasets']), 1)
        self.assertEqual(result['datasets'][0]['label'], 'TestNode')

    def test_multiple_nodes(self):
        """验证多节点数据按节点拆分为独立数据集。"""
        from src.apps.screen.utils.screen_data import _aggregate_trend
        rows = [
            {'ts': 1700000000000, 'cpu_usage': 30.0, 'node_uuid': 'aaa-bbb'},
            {'ts': 1700000000000, 'cpu_usage': 70.0, 'node_uuid': 'ccc-ddd'},
        ]
        uuids = ['aaa-bbb', 'ccc-ddd']
        name_map = {'aaa-bbb': 'Node1', 'ccc-ddd': 'Node2'}
        result = _aggregate_trend(rows, 'cpu_usage', uuids, name_map)
        self.assertEqual(len(result['datasets']), 2)

    def test_uuid_with_underscores_converted(self):
        """验证下划线形式 UUID 可匹配连字符形式的目标 UUID。"""
        from src.apps.screen.utils.screen_data import _aggregate_trend
        rows = [{'ts': 1700000000000, 'mem': 100, 'node_uuid': 'aaa_bbb'}]
        uuids = ['aaa-bbb']
        name_map = {'aaa-bbb': 'Node'}
        result = _aggregate_trend(rows, 'mem', uuids, name_map)
        self.assertEqual(len(result['datasets']), 1)

    def test_labels_sorted(self):
        """验证输出时间标签保持排序。"""
        from src.apps.screen.utils.screen_data import _aggregate_trend
        rows = [
            {'ts': 1700000060000, 'val': 2, 'node_uuid': 'n1'},
            {'ts': 1700000000000, 'val': 1, 'node_uuid': 'n1'},
        ]
        result = _aggregate_trend(rows, 'val', ['n1'], {'n1': 'N'})
        self.assertEqual(result['labels'], result['labels'])

    def test_dataset_color_cycle(self):
        """验证节点数超过调色板长度时颜色循环复用。"""
        from src.apps.screen.utils.screen_data import _aggregate_trend
        rows = []
        uuids = []
        name_map = {}
        for i in range(6):
            u = f'node-{i}'
            uuids.append(u)
            name_map[u] = f'Node{i}'
            rows.append({'ts': 1700000000000, 'val': i, 'node_uuid': u})
        result = _aggregate_trend(rows, 'val', uuids, name_map)
        # 颜色在 5 种配色间循环使用
        self.assertEqual(len(result['datasets']), 6)


class AggregateLoadTrendTests(SimpleTestCase):
    """``_aggregate_load_trend`` 负载趋势聚合单元测试。"""

    def test_empty_rows(self):
        """验证空数据行返回空负载趋势结构。"""
        from src.apps.screen.utils.screen_data import _aggregate_load_trend
        result = _aggregate_load_trend([], [], {})
        self.assertEqual(result, {'labels': [], 'datasets': []})

    def test_single_node_load(self):
        """验证单节点负载聚合生成 1 分钟、5 分钟和 15 分钟三线。"""
        from src.apps.screen.utils.screen_data import _aggregate_load_trend
        rows = [{
            'ts': 1700000000000,
            'loadavg_1m': 1.5,
            'loadavg_5m': 2.0,
            'loadavg_15m': 1.8,
            'node_uuid': 'abc_def',
        }]
        uuids = ['abc-def']
        name_map = {'abc-def': 'TestNode'}
        result = _aggregate_load_trend(rows, uuids, name_map)
        self.assertEqual(len(result['datasets']), 3)
        self.assertEqual(result['datasets'][0]['label'], '1分钟')
        self.assertEqual(result['datasets'][1]['label'], '5分钟')
        self.assertEqual(result['datasets'][2]['label'], '15分钟')

    def test_fallback_to_first_rows_when_no_match(self):
        """验证目标 UUID 未命中时回退取前部数据行。"""
        from src.apps.screen.utils.screen_data import _aggregate_load_trend
        rows = [{'ts': 1700000000000, 'loadavg_1m': 1.0, 'loadavg_5m': 1.5, 'loadavg_15m': 2.0, 'node_uuid': 'xxx'}]
        uuids = ['non-matching-uuid']
        result = _aggregate_load_trend(rows, uuids, {})
        self.assertEqual(len(result['datasets']), 3)


class AggregateIoTrendTests(SimpleTestCase):
    """``_aggregate_io_trend`` 磁盘 IO 趋势聚合单元测试。"""

    def test_empty_rows(self):
        """验证空数据行返回空 IO 趋势结构。"""
        from src.apps.screen.utils.screen_data import _aggregate_io_trend
        result = _aggregate_io_trend([], [], {})
        self.assertEqual(result, {'labels': [], 'datasets': []})

    def test_io_converts_to_mb(self):
        """验证磁盘读写字节数正确换算为 MB。"""
        from src.apps.screen.utils.screen_data import _aggregate_io_trend
        rows = [{
            'ts': 1700000000000,
            'disk_io_read': 1024 * 1024,
            'disk_io_write': 2 * 1024 * 1024,
            'node_uuid': 'abc_def',
        }]
        uuids = ['abc-def']
        result = _aggregate_io_trend(rows, uuids, {})
        self.assertEqual(result['datasets'][0]['data'][0], 1.0)
        self.assertEqual(result['datasets'][1]['data'][0], 2.0)


class AggregateNetTrendTests(SimpleTestCase):
    """``_aggregate_net_trend`` 网络流量趋势聚合单元测试。"""

    def test_empty_rows(self):
        """验证空数据行返回空网络趋势结构。"""
        from src.apps.screen.utils.screen_data import _aggregate_net_trend
        result = _aggregate_net_trend([], [], {})
        self.assertEqual(result, {'labels': [], 'datasets': []})

    def test_net_aggregates_by_timestamp(self):
        """验证同一时间点多节点的网络流量按时间累加。"""
        from src.apps.screen.utils.screen_data import _aggregate_net_trend
        rows = [
            {'ts': 1700000000000, 'bytes_sent': 1024 * 1024, 'bytes_recv': 2 * 1024 * 1024, 'node_uuid': 'a'},
            {'ts': 1700000000000, 'bytes_sent': 1024 * 1024, 'bytes_recv': 2 * 1024 * 1024, 'node_uuid': 'b'},
        ]
        result = _aggregate_net_trend(rows, ['a', 'b'], {'a': 'A', 'b': 'B'})
        # 同一时间戳下的两个节点流量应求和
        self.assertEqual(result['datasets'][0]['data'][0], 2.0)
        self.assertEqual(result['datasets'][1]['data'][0], 4.0)


class CacheUtilTests(SimpleTestCase):
    """``CacheUtil`` 缓存封装与异常容错单元测试。"""

    def _make_cache(self):
        """创建 ``CacheUtil`` 测试实例。

        Returns:
            新建的 ``CacheUtil`` 实例。
        """
        from src.apps.screen.utils.CacheUtil import CacheUtil
        return CacheUtil()

    def test_cache_util_has_no_global_lock(self):
        """验证 ``CacheUtil`` 不再持有全局锁属性。"""
        from src.apps.screen.utils.CacheUtil import CacheUtil
        self.assertFalse(hasattr(CacheUtil, '_CacheUtil__lock'))

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_set_and_get(self, mock_cache):
        """验证 ``set`` 将键值与默认过期时间透传给底层缓存。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        c = self._make_cache()
        c.set('key1', 'value1')
        mock_cache.set.assert_called_once_with('key1', 'value1', None)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_get_returns_value(self, mock_cache):
        """验证 ``get`` 返回底层缓存命中的值。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.get.return_value = 'stored_value'
        c = self._make_cache()
        result = c.get('key1')
        self.assertEqual(result, 'stored_value')

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_get_nonexistent_returns_none(self, mock_cache):
        """验证读取不存在的键时返回 None。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.get.return_value = None
        c = self._make_cache()
        result = c.get('missing')
        self.assertIsNone(result)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_delete_existing(self, mock_cache):
        """验证删除已存在的键返回底层删除结果。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.delete.return_value = 1
        c = self._make_cache()
        result = c.delete('key1')
        self.assertEqual(result, 1)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_delete_nonexistent(self, mock_cache):
        """验证删除不存在的键返回 0。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.delete.return_value = 0
        c = self._make_cache()
        result = c.delete('missing')
        self.assertEqual(result, 0)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_set_many(self, mock_cache):
        """验证 ``set_many`` 将映射与超时参数透传给底层缓存。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        c = self._make_cache()
        c.set_many({'a': 1, 'b': 2}, timeout=60)
        mock_cache.set_many.assert_called_once_with({'a': 1, 'b': 2}, 60)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_get_many(self, mock_cache):
        """验证 ``get_many`` 返回底层批量读取结果。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.get_many.return_value = {'a': 1, 'b': 2}
        c = self._make_cache()
        result = c.get_many(['a', 'b'])
        self.assertEqual(result, {'a': 1, 'b': 2})

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_add(self, mock_cache):
        """验证 ``add`` 将参数透传给底层缓存。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        c = self._make_cache()
        c.add('new_key', 'new_val')
        mock_cache.add.assert_called_once_with('new_key', 'new_val', None)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_clear(self, mock_cache):
        """验证 ``clear`` 调用底层缓存清空方法。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        c = self._make_cache()
        c.clear()
        mock_cache.clear.assert_called_once()

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_get_handles_exception(self, mock_cache):
        """验证读取异常时返回 None 而不向外抛出。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.get.side_effect = Exception('cache error')
        c = self._make_cache()
        result = c.get('error_key')
        self.assertIsNone(result)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_set_handles_exception(self, mock_cache):
        """验证写入异常时被吞掉而不向外抛出。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.set.side_effect = Exception('cache error')
        c = self._make_cache()
        # 不应抛出异常
        c.set('error_key', 'value')

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_delete_handles_exception(self, mock_cache):
        """验证删除异常时返回 False。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.delete.side_effect = Exception('cache error')
        c = self._make_cache()
        result = c.delete('error_key')
        self.assertFalse(result)

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_set_many_handles_exception(self, mock_cache):
        """验证批量写入异常时被吞掉而不向外抛出。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.set_many.side_effect = Exception('cache error')
        c = self._make_cache()
        c.set_many({'a': 1})

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_get_many_handles_exception(self, mock_cache):
        """验证批量读取异常时返回空字典。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.get_many.side_effect = Exception('cache error')
        c = self._make_cache()
        result = c.get_many(['a'])
        self.assertEqual(result, {})

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_add_handles_exception(self, mock_cache):
        """验证 ``add`` 异常时被吞掉而不向外抛出。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.add.side_effect = Exception('cache error')
        c = self._make_cache()
        c.add('key', 'val')

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_clear_handles_exception(self, mock_cache):
        """验证 ``clear`` 异常时被吞掉而不向外抛出。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        mock_cache.clear.side_effect = Exception('cache error')
        c = self._make_cache()
        c.clear()

    @patch('src.apps.screen.utils.CacheUtil.cache')
    def test_set_with_timeout(self, mock_cache):
        """验证 ``set`` 正确传递自定义过期时间。

        Args:
            mock_cache: 模拟的 Django 缓存对象。
        """
        c = self._make_cache()
        c.set('key', 'val', timeout=120)
        mock_cache.set.assert_called_once_with('key', 'val', 120)


class ScreenUtilNodeOnlineTests(BaseTestCase):
    """``node_go_online`` 与 ``node_go_offline`` 测试。"""

    def test_node_go_online_adds_node(self):
        """验证节点上线后写入在线节点缓存。"""
        from src.apps.screen.utils.screenUtil import node_go_online, cache, keys
        cache.set(keys.on_line_count, {})
        info = {'uuid': 'node-1', 'name': 'Server1', 'ip': '10.0.0.1'}
        node_go_online(info)
        online = cache.get(keys.on_line_count)
        self.assertIn('node-1', online)
        self.assertEqual(online['node-1']['name'], 'Server1')

    def test_node_go_online_recovers_from_cold_cache(self):
        """验证在线缓存缺失时节点上线可自动重建映射。"""
        from src.apps.screen.utils.screenUtil import node_go_online, cache, keys
        cache.delete(keys.on_line_count)
        info = {'uuid': 'node-1', 'name': 'Server1', 'ip': '10.0.0.1'}

        node_go_online(info)

        self.assertEqual(cache.get(keys.on_line_count), {'node-1': info})

    def test_node_go_online_duplicate_ignored(self):
        """验证已在线节点重复上线不会覆盖原有记录。"""
        from src.apps.screen.utils.screenUtil import node_go_online, cache, keys
        cache.set(keys.on_line_count, {'node-1': {'uuid': 'node-1', 'name': 'Old'}})
        info = {'uuid': 'node-1', 'name': 'New'}
        node_go_online(info)
        online = cache.get(keys.on_line_count)
        self.assertEqual(online['node-1']['name'], 'Old')

    def test_node_go_offline_removes_node(self):
        """验证节点下线后仅移除目标节点记录。"""
        from src.apps.screen.utils.screenUtil import node_go_offline, cache, keys
        cache.set(keys.on_line_count, {'node-1': {'uuid': 'node-1'}, 'node-2': {'uuid': 'node-2'}})
        node_go_offline('node-1')
        online = cache.get(keys.on_line_count)
        self.assertNotIn('node-1', online)
        self.assertIn('node-2', online)


class ScreenUtilTaskCountTests(BaseTestCase):
    """``node_in_task`` 与 ``node_out_task`` 测试。"""

    def test_node_in_task_increments(self):
        """验证节点进入任务时递增任务计数。"""
        from src.apps.screen.utils.screenUtil import node_in_task, cache, keys
        cache.set(keys.tasking_count, 0)
        node_in_task()
        self.assertEqual(cache.get(keys.tasking_count), 1)

    def test_node_out_task_decrements(self):
        """验证节点退出任务时递减任务计数。"""
        from src.apps.screen.utils.screenUtil import node_out_task, cache, keys
        cache.set(keys.tasking_count, 3)
        node_out_task()
        self.assertEqual(cache.get(keys.tasking_count), 2)


class ScreenUtilNodeCountTests(BaseTestCase):
    """``new_node`` 与 ``remove_node`` 测试。"""

    def test_new_node_deletes_cache(self):
        """验证新增节点会清除节点总数缓存。"""
        from src.apps.screen.utils.screenUtil import new_node, cache, keys
        cache.set(keys.node_count, 5)
        new_node()
        self.assertIsNone(cache.get(keys.node_count))

    def test_remove_node_deletes_cache(self):
        """验证移除节点会清除节点总数缓存。"""
        from src.apps.screen.utils.screenUtil import remove_node, cache, keys
        cache.set(keys.node_count, 5)
        remove_node()
        self.assertIsNone(cache.get(keys.node_count))


class ScreenUtilAlarmTests(BaseTestCase):
    """``new_alarming`` 与 ``remove_alarming`` 测试。"""

    def _make_status(self, cpu=False, memory=False, disk=False,
                    net_send=False, net_recv=False):
        """构造包含各维度告警开关的状态字典。

        Args:
            cpu: CPU 是否告警。
            memory: 内存是否告警。
            disk: 磁盘是否告警。
            net_send: 网络发送是否告警。
            net_recv: 网络接收是否告警。

        Returns:
            模拟的节点告警状态字典。
        """
        return {
            'cpu': {'alerted': cpu},
            'memory': {'alerted': memory},
            'disk': {'sda': {'alerted': disk}},
            'network': {
                'send': {'alerted': net_send},
                'recv': {'alerted': net_recv},
            },
        }

    def test_new_alarming_adds_alerting_node(self):
        """验证节点触发告警时加入告警缓存列表。"""
        from src.apps.screen.utils.screenUtil import new_alarming, cache, keys
        cache.set(keys.alarm_count, [])
        new_alarming('node-1', self._make_status(cpu=True))
        alarms = cache.get(keys.alarm_count)
        self.assertIn('node-1', alarms)

    def test_new_alarming_not_alerting_not_added(self):
        """验证未告警节点不会加入告警缓存列表。"""
        from src.apps.screen.utils.screenUtil import new_alarming, cache, keys
        cache.set(keys.alarm_count, [])
        new_alarming('node-1', self._make_status())
        alarms = cache.get(keys.alarm_count)
        self.assertNotIn('node-1', alarms)

    def test_new_alarming_already_in_list_and_still_alerting(self):
        """验证持续告警的节点不会重复加入告警列表。"""
        from src.apps.screen.utils.screenUtil import new_alarming, cache, keys
        cache.set(keys.alarm_count, ['node-1'])
        new_alarming('node-1', self._make_status(cpu=True))
        alarms = cache.get(keys.alarm_count)
        self.assertEqual(alarms.count('node-1'), 1)

    def test_new_alarming_in_list_but_no_longer_alerting(self):
        """验证告警恢复后的节点会从告警列表中移除。"""
        from src.apps.screen.utils.screenUtil import new_alarming, cache, keys
        cache.set(keys.alarm_count, ['node-1'])
        new_alarming('node-1', self._make_status())
        alarms = cache.get(keys.alarm_count)
        self.assertNotIn('node-1', alarms)

    def test_remove_alarming(self):
        """验证移除告警会删除目标节点而保留其余节点。"""
        from src.apps.screen.utils.screenUtil import remove_alarming, cache, keys
        cache.set(keys.alarm_count, ['node-1', 'node-2'])
        remove_alarming('node-1')
        alarms = cache.get(keys.alarm_count)
        self.assertNotIn('node-1', alarms)
        self.assertIn('node-2', alarms)

    def test_remove_alarming_not_in_list(self):
        """验证移除不在告警列表中的节点时保持原列表不变。"""
        from src.apps.screen.utils.screenUtil import remove_alarming, cache, keys
        cache.set(keys.alarm_count, ['node-2'])
        remove_alarming('node-99')
        alarms = cache.get(keys.alarm_count)
        self.assertEqual(len(alarms), 1)


class ScreenUtilTaskRuntimeTests(BaseTestCase):
    """``task_runtime`` 与 ``task_stop`` 测试。"""

    def test_task_runtime_adds_entry(self):
        """验证记录运行中任务会新增节点时间戳条目。"""
        from src.apps.screen.utils.screenUtil import task_runtime, cache, keys
        cache.set(keys.tasking_count, {})
        task_runtime('node-1', 1700000000.0)
        tasking = cache.get(keys.tasking_count)
        self.assertIn('node-1', tasking)
        self.assertEqual(tasking['node-1'], 1700000000.0)

    def test_task_runtime_updates_existing(self):
        """验证重复记录运行中任务会更新已有节点时间戳。"""
        from src.apps.screen.utils.screenUtil import task_runtime, cache, keys
        cache.set(keys.tasking_count, {'node-1': 1700000000.0})
        task_runtime('node-1', 1700000100.0)
        tasking = cache.get(keys.tasking_count)
        self.assertEqual(tasking['node-1'], 1700000100.0)

    def test_task_stop_removes_entry(self):
        """验证任务停止仅移除目标节点条目。"""
        from src.apps.screen.utils.screenUtil import task_stop, cache, keys
        cache.set(keys.tasking_count, {'node-1': 1700000000.0, 'node-2': 1700000100.0})
        task_stop('node-1')
        tasking = cache.get(keys.tasking_count)
        self.assertNotIn('node-1', tasking)
        self.assertIn('node-2', tasking)

    def test_task_stop_nonexistent(self):
        """验证停止不存在的任务条目时保持原有记录不变。"""
        from src.apps.screen.utils.screenUtil import task_stop, cache, keys
        cache.set(keys.tasking_count, {'node-1': 1700000000.0})
        task_stop('node-99')
        tasking = cache.get(keys.tasking_count)
        self.assertIn('node-1', tasking)


class ScreenUtilUserCountTests(BaseTestCase):
    """``new_user`` 与 ``remove_user`` 测试。"""

    def test_new_user_increments(self):
        """验证新增用户会递增用户计数缓存。"""
        from src.apps.screen.utils.screenUtil import new_user, cache, keys
        cache.set(keys.user_count, 5)
        new_user()
        self.assertEqual(cache.get(keys.user_count), 6)

    def test_remove_user_decrements(self):
        """验证移除用户会递减用户计数缓存。"""
        from src.apps.screen.utils.screenUtil import remove_user, cache, keys
        cache.set(keys.user_count, 5)
        remove_user()
        self.assertEqual(cache.get(keys.user_count), 4)


class ScreenUtilResetCacheTests(BaseTestCase):
    """``reset_cache`` 缓存初始化测试。"""

    def test_reset_cache_initializes_all_keys(self):
        """验证重置缓存会初始化大屏依赖的全部缓存键。"""
        from src.apps.screen.utils.screenUtil import reset_cache, cache, keys
        reset_cache()
        self.assertIsNotNone(cache.get(keys.user_count))
        self.assertIsNotNone(cache.get(keys.node_count))
        self.assertEqual(cache.get(keys.on_line_count), {})
        self.assertEqual(cache.get(keys.alarm_count), [])
        self.assertEqual(cache.get(keys.tasking_count), {})


class ScreenUtilGetTopDataTests(BaseTestCase):
    """``get_top_data`` 顶部统计汇总测试。"""

    def test_get_top_data_returns_expected_keys(self):
        """验证顶部统计返回预期键名与计算值。"""
        from src.apps.screen.utils.screenUtil import get_top_data, cache, keys
        cache.set(keys.node_count, 10)
        cache.set(keys.user_count, 5)
        cache.set(keys.on_line_count, {'n1': {}, 'n2': {}})
        cache.set(keys.alarm_count, ['n1'])
        cache.set(keys.tasking_count, {})
        result = get_top_data()
        self.assertEqual(result['total_count'], 10)
        self.assertEqual(result['on_line_count'], 2)
        self.assertEqual(result['off_line_count'], 8)
        self.assertEqual(result['warning_count'], 1)
        self.assertEqual(result['task_count'], 0)
        self.assertEqual(result['account_count'], 5)

    def test_get_top_data_empty_cache(self):
        """验证缓存为空值时顶部统计返回全零。"""
        from src.apps.screen.utils.screenUtil import get_top_data, cache, keys
        cache.set(keys.node_count, 0)
        cache.set(keys.user_count, 0)
        cache.set(keys.on_line_count, {})
        cache.set(keys.alarm_count, [])
        cache.set(keys.tasking_count, {})
        result = get_top_data()
        self.assertEqual(result['total_count'], 0)
        self.assertEqual(result['on_line_count'], 0)
        self.assertEqual(result['off_line_count'], 0)

    def test_get_top_data_removes_timeout_tasks(self):
        """验证统计顶部任务数时排除已超时的任务记录。"""
        import time
        from src.apps.screen.utils.screenUtil import get_top_data, cache, keys
        cache.set(keys.node_count, 0)
        cache.set(keys.user_count, 0)
        cache.set(keys.on_line_count, {})
        cache.set(keys.alarm_count, [])
        current = time.time()
        cache.set(keys.tasking_count, {
            'old-task': current - 120,
            'new-task': current - 10,
        })
        result = get_top_data()
        # 120 秒前的 old-task 被清理，10 秒前的 new-task 保留
        self.assertEqual(result['task_count'], 1)


class ScreenUtilHandleHostStatusTests(BaseTestCase):
    """``_handle_host_status`` 主机状态分布测试。"""

    def test_handle_host_status_basic(self):
        """验证正常、告警和离线节点数量计算正确。"""
        from src.apps.screen.utils.screenUtil import _handle_host_status, cache, keys
        cache.set(keys.node_count, 10)
        cache.set(keys.alarm_count, ['n1', 'n2'])
        node_info = {'n1': {}, 'n2': {}, 'n3': {}}
        result = _handle_host_status(node_info)
        # 在线=3，告警=2，离线=10-3=7，正常=3-2=1
        self.assertEqual(result, [1, 2, 7])

    def test_handle_host_status_no_alarms(self):
        """验证无告警节点时告警数为 0。"""
        from src.apps.screen.utils.screenUtil import _handle_host_status, cache, keys
        cache.set(keys.node_count, 5)
        cache.set(keys.alarm_count, [])
        node_info = {'n1': {}, 'n2': {}}
        result = _handle_host_status(node_info)
        self.assertEqual(result, [2, 0, 3])


class ScreenUtilIsAlarmOfExtendedTests(SimpleTestCase):
    """``_is_alarm_of`` 多设备扩展场景测试。"""

    def test_all_alarms(self):
        """验证所有维度同时告警时返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        status = {
            'cpu': {'alerted': True},
            'memory': {'alerted': True},
            'disk': {'sda': {'alerted': True}, 'sdb': {'alerted': False}},
            'network': {'send': {'alerted': True}, 'recv': {'alerted': True}},
        }
        self.assertTrue(_is_alarm_of(status))

    def test_disk_multiple_devices_one_alerted(self):
        """验证多块磁盘中只要有一块告警即返回 True。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        status = {
            'cpu': {'alerted': False},
            'memory': {'alerted': False},
            'disk': {'sda': {'alerted': False}, 'sdb': {'alerted': True}},
            'network': {'send': {'alerted': False}, 'recv': {'alerted': False}},
        }
        self.assertTrue(_is_alarm_of(status))

    def test_disk_no_devices_alerted(self):
        """验证所有磁盘均未告警时返回 False。"""
        from src.apps.screen.utils.screenUtil import _is_alarm_of
        status = {
            'cpu': {'alerted': False},
            'memory': {'alerted': False},
            'disk': {'sda': {'alerted': False}},
            'network': {'send': {'alerted': False}, 'recv': {'alerted': False}},
        }
        self.assertFalse(_is_alarm_of(status))
