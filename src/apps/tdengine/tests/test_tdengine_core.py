"""本文件测试 TDengine 核心行为：配置解析、时间换算、API 调用计数、查询读写、客户端生命周期、schema 建表、按进程加速器采样、降采样与并发查询。"""

import asyncio
import os
import time
from datetime import datetime, timezone as datetime_timezone
from unittest.mock import patch, AsyncMock
from zoneinfo import ZoneInfo

import pytest
from django.test import SimpleTestCase
from django.test import override_settings
from src.util.cache_keys import (
    TD_SUBTABLE_NODE_USAGE, TD_SUBTABLE_NODE_CPU_CORE,
    TD_SUBTABLE_NODE_NETWORK, TD_SUBTABLE_NODE_ACCELERATOR,
)

TEST_NODE_UUID = '11111111-2222-3333-4444-555555555555'
TEST_NODE_SAFE = '11111111_2222_3333_4444_555555555555'
TEST_TDENGINE_SETTINGS = {
    'URL': 'http://tdengine.test:6041',
    'USER': 'root',
    'PASSWORD': 'taosdata',
    'DATABASE': 'tenon',
    'KEEP_DAYS': 180,
}


@pytest.fixture(autouse=True)
def _isolate_tdengine_runtime_mode():
    """把用例固定在"TDengine 已配置且未降级"模式。

    本文件的查询/写入用例只验证 TDengine 侧 SQL 与客户端行为。宿主未配置
    ``TDENGINE_URL``（主库模式）或常驻 dev server 持续刷新
    ``tdengine_degraded`` 键时，分流会改走主库降级表，在 SimpleTestCase
    下触发 threaded-connection 守卫。这里显式固定运行模式，避免用例依赖
    部署环境与并发进程。
    """
    from src.apps.tdengine.degradation import TdengineMode, _cache_clear_degraded

    _cache_clear_degraded()
    with patch(
        'src.apps.tdengine.degradation.current_mode',
        return_value=TdengineMode(enabled=True, degraded=False),
    ):
        yield
    _cache_clear_degraded()


class TDengineConfigTests(SimpleTestCase):
    """配置解析测试：运行时环境变量优先于持久化安装配置。"""

    @override_settings(TDENGINE={
        'URL': 'http://persisted:6041', 'USER': 'persisted-user',
        'PASSWORD': 'persisted-password', 'DATABASE': 'persisted-db', 'KEEP_DAYS': 180,
    })
    def test_explicit_runtime_environment_overrides_persisted_install_config(self):
        """运行时环境变量优先于持久化安装配置。"""
        from src.apps.tdengine.config import get_tdengine_config

        with patch.dict(os.environ, {
            'TDENGINE_URL': 'http://runtime:6041',
            'TDENGINE_USER': 'runtime-user',
            'TDENGINE_PASSWORD': 'runtime-password',
            'TDENGINE_DB': 'runtime-db',
            'TDENGINE_KEEP_DAYS': '30',
        }):
            self.assertEqual(get_tdengine_config(), {
                'url': 'http://runtime:6041',
                'user': 'runtime-user',
                'password': 'runtime-password',
                'database': 'runtime-db',
                'keep_days': 30,
            })


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
class ParseToMsTests(SimpleTestCase):
    """时间字符串转毫秒解析测试（_parse_to_ms）。"""

    def test_standard_format(self):
        """标准格式按项目时区解析为毫秒。"""
        from src.apps.tdengine.query import _parse_to_ms
        result = _parse_to_ms('2025-01-15 14:30:00')
        expected = int(datetime(2025, 1, 15, 14, 30, 0, tzinfo=ZoneInfo('Asia/Shanghai')).timestamp() * 1000)
        self.assertEqual(result, expected)

    def test_iso_format_t(self):
        """无秒的 ISO T 分隔格式能正确解析。"""
        from src.apps.tdengine.query import _parse_to_ms
        result = _parse_to_ms('2025-01-15T14:30')
        expected = int(datetime(2025, 1, 15, 14, 30, 0, tzinfo=ZoneInfo('Asia/Shanghai')).timestamp() * 1000)
        self.assertEqual(result, expected)

    def test_iso_format_t_with_seconds(self):
        """含秒的 ISO T 分隔格式能正确解析。"""
        from src.apps.tdengine.query import _parse_to_ms
        result = _parse_to_ms('2025-01-15T14:30:00')
        expected = int(datetime(2025, 1, 15, 14, 30, 0, tzinfo=ZoneInfo('Asia/Shanghai')).timestamp() * 1000)
        self.assertEqual(result, expected)

    def test_date_only(self):
        """仅日期字符串按当日零点解析。"""
        from src.apps.tdengine.query import _parse_to_ms
        result = _parse_to_ms('2025-01-15')
        expected = int(datetime(2025, 1, 15, 0, 0, 0, tzinfo=ZoneInfo('Asia/Shanghai')).timestamp() * 1000)
        self.assertEqual(result, expected)

    def test_invalid_format_raises(self):
        """非法格式抛出 ValueError。"""
        from src.apps.tdengine.query import _parse_to_ms
        with self.assertRaises(ValueError):
            _parse_to_ms('not-a-date')

    def test_empty_value_raises(self):
        """空字符串抛出 ValueError。"""
        from src.apps.tdengine.query import _parse_to_ms
        with self.assertRaises(ValueError):
            _parse_to_ms('')

    def test_midnight(self):
        """零点时间正确解析。"""
        from src.apps.tdengine.query import _parse_to_ms
        result = _parse_to_ms('2025-06-01 00:00:00')
        expected = int(datetime(2025, 6, 1, 0, 0, 0, tzinfo=ZoneInfo('Asia/Shanghai')).timestamp() * 1000)
        self.assertEqual(result, expected)


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
class MsToDatetimeTests(SimpleTestCase):
    """毫秒转时间字符串测试（_ms_to_datetime）。"""

    def test_valid_milliseconds(self):
        """有效毫秒转换为带时区的 ISO 字符串。"""
        from src.apps.tdengine.query import _ms_to_datetime
        dt = datetime(2025, 1, 15, 14, 30, 0, tzinfo=datetime_timezone.utc)
        ms = int(dt.timestamp() * 1000)
        self.assertEqual(_ms_to_datetime(ms), '2025-01-15T14:30:00+00:00')

    def test_zero_returns_empty(self):
        """毫秒为 0 时返回空字符串。"""
        from src.apps.tdengine.query import _ms_to_datetime
        self.assertEqual(_ms_to_datetime(0), '')

    def test_none_returns_empty(self):
        """毫秒为 None 时返回空字符串。"""
        from src.apps.tdengine.query import _ms_to_datetime
        self.assertEqual(_ms_to_datetime(None), '')

    def test_empty_string_returns_empty(self):
        """空字符串输入返回空字符串。"""
        from src.apps.tdengine.query import _ms_to_datetime
        self.assertEqual(_ms_to_datetime(''), '')

    def test_iso_string_z(self):
        """带 Z 后缀的 ISO 字符串被正确解析。"""
        from src.apps.tdengine.query import _ms_to_datetime
        result = _ms_to_datetime('2025-01-15T14:30:00Z')
        self.assertIn('2025-01-15', result)
        self.assertIn('14:30:00', result)

    def test_iso_string_no_z(self):
        """无 Z 后缀的 ISO 字符串按项目时区解析。"""
        from src.apps.tdengine.query import _ms_to_datetime
        result = _ms_to_datetime('2025-01-15T14:30:00')
        self.assertEqual(result, '2025-01-15T06:30:00+00:00')

    def test_roundtrip(self):
        """解析再转换的往返结果一致。"""
        from src.apps.tdengine.query import _parse_to_ms, _ms_to_datetime
        original = '2025-03-20 10:15:30'
        ms = _parse_to_ms(original)
        result = _ms_to_datetime(ms)
        self.assertEqual(result, '2025-03-20T02:15:30+00:00')

    def test_large_timestamp(self):
        """超大时间戳（远未来）正常转换。"""
        from src.apps.tdengine.query import _ms_to_datetime
        dt = datetime(2099, 12, 31, 23, 59, 59, tzinfo=datetime_timezone.utc)
        ms = int(dt.timestamp() * 1000)
        result = _ms_to_datetime(ms)
        self.assertIn('2099', result)

    def test_negative_ms_returns_string(self):
        """负毫秒返回字符串而不崩溃。"""
        from src.apps.tdengine.query import _ms_to_datetime
        result = _ms_to_datetime(-1000)
        # 负时间戳可能产生意外日期，但不应崩溃
        self.assertIsInstance(result, str)


class TDengineApiCallCountTests(SimpleTestCase):
    """接口调用计数写入与子表命名测试。"""

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_write_api_call_count_escapes_path_and_writes(self, mock_client):
        """写入时转义路径中的单引号并落入正确子表。"""
        from src.apps.tdengine.query import TDengineQuery

        mock_client.insert.return_value = True

        result = TDengineQuery.write_api_call_count("/api/a'b", 3, 10)

        self.assertTrue(result)
        sql = mock_client.insert.call_args.args[0]
        self.assertIn("USING st_api_call_count TAGS", sql)
        self.assertIn("d_api_call_count_", sql)
        self.assertIn("600000", sql)
        self.assertIn("/api/a''b", sql)
        self.assertIn("VALUES (600000, 3)", sql)

    def test_api_call_count_paths_use_distinct_deterministic_subtables(self):
        """不同路径映射到不同且确定的子表名。"""
        from src.apps.tdengine.query import api_call_count_subtable_name

        self.assertEqual(
            api_call_count_subtable_name("/api/dashboard/statistics"),
            api_call_count_subtable_name("/api/dashboard/statistics"),
        )
        self.assertNotEqual(
            api_call_count_subtable_name("/api/dashboard/statistics"),
            api_call_count_subtable_name("/api/auth/login"),
        )

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_write_api_call_count_returns_false_on_client_error(self, mock_client):
        """客户端异常时写入返回 False。"""
        from src.apps.tdengine.query import TDengineQuery

        mock_client.insert.side_effect = RuntimeError("td down")

        self.assertFalse(TDengineQuery.write_api_call_count("/api/test", 1, 1))

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_write_api_call_count_returns_false_when_client_missing(self, mock_client):
        """客户端属性缺失时写入返回 False。"""
        from src.apps.tdengine.query import TDengineQuery

        mock_client.insert.side_effect = AttributeError("missing")

        self.assertFalse(TDengineQuery.write_api_call_count("/api/test", 1, 1))


def _run_async(coro):
    """在同步测试中运行协程的辅助函数。"""
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()


class TDengineQueryWriteTests(SimpleTestCase):
    """写入方法的测试（TDengineQuery.write_* 系列）。"""

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    def test_write_node_usage_with_timestamp(self, mock_ensure, mock_client):
        """按指定时间戳写入节点使用率并创建子表。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        ts = datetime(2025, 6, 1, 12, 0, 0)
        result = _run_async(TDengineQuery.write_node_usage(
            TEST_NODE_UUID, 50, 1024, 512, 100, 200, 1.5, 2.0, 1.8, timestamp=ts
        ))
        self.assertTrue(result)
        mock_ensure.assert_called_once_with(TEST_NODE_UUID)
        mock_client.ainsert.assert_called_once()
        sql = mock_client.ainsert.call_args[0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_USAGE}_{TEST_NODE_SAFE}', sql)
        self.assertIn('50', sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    def test_write_node_usage_now(self, mock_ensure, mock_client):
        """未提供时间戳时以当前时间写入。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        before = int(time.time() * 1000)
        result = _run_async(TDengineQuery.write_node_usage(
            TEST_NODE_UUID, 50, 1024, 512, 100, 200, 1.5, 2.0, 1.8
        ))
        self.assertTrue(result)
        sql = mock_client.ainsert.call_args[0][0]
        timestamp = int(sql.split('VALUES (', 1)[1].split(',', 1)[0])
        self.assertLessEqual(before, timestamp)
        self.assertLessEqual(timestamp, int(time.time() * 1000))

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock)
    def test_write_cpu_core_usage(self, mock_ensure, mock_client):
        """按指定时间戳写入单核使用率。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        ts = datetime(2025, 6, 1, 12, 0, 0)
        result = _run_async(TDengineQuery.write_cpu_core_usage(
            TEST_NODE_UUID, 0, 75.5, timestamp=ts
        ))
        self.assertTrue(result)
        mock_ensure.assert_called_once_with(TEST_NODE_UUID, 0)
        sql = mock_client.ainsert.call_args[0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_CPU_CORE}_{TEST_NODE_SAFE}_0', sql)
        self.assertIn('75.5', sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock)
    def test_write_cpu_core_usage_now(self, mock_ensure, mock_client):
        """未提供时间戳时以当前时间写入单核使用率。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        before = int(time.time() * 1000)
        result = _run_async(TDengineQuery.write_cpu_core_usage(
            TEST_NODE_UUID, 1, 50.0
        ))
        self.assertTrue(result)
        sql = mock_client.ainsert.call_args[0][0]
        timestamp = int(sql.split('VALUES (', 1)[1].split(',', 1)[0])
        self.assertLessEqual(before, timestamp)
        self.assertLessEqual(timestamp, int(time.time() * 1000))
        self.assertIn(f'{TD_SUBTABLE_NODE_CPU_CORE}_{TEST_NODE_SAFE}_1', sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock)
    def test_write_network_usage(self, mock_ensure, mock_client):
        """按指定时间戳写入网卡流量。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        ts = datetime(2025, 6, 1, 12, 0, 0)
        result = _run_async(TDengineQuery.write_network_usage(
            TEST_NODE_UUID, 'eth0', 1000, 2000, timestamp=ts
        ))
        self.assertTrue(result)
        mock_ensure.assert_called_once_with(TEST_NODE_UUID, 'eth0')
        sql = mock_client.ainsert.call_args[0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}_eth0', sql)
        self.assertIn('1000', sql)
        self.assertIn('2000', sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock)
    def test_write_network_usage_port_with_dots(self, mock_ensure, mock_client):
        """网卡名中的点在子表名里转为下划线。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.write_network_usage(
            TEST_NODE_UUID, 'eth0.1', 100, 200
        ))
        self.assertTrue(result)
        sql = mock_client.ainsert.call_args[0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}_eth0_1', sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock)
    def test_write_network_usage_all_port_uses_schema_table_name(self, mock_ensure, mock_client):
        """聚合端口 _all 使用 schema 表名（不产生双下划线）。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.write_network_usage(
            TEST_NODE_UUID, '_all', 100, 200
        ))
        self.assertTrue(result)
        mock_ensure.assert_called_once_with(TEST_NODE_UUID, '_all')
        sql = mock_client.ainsert.call_args[0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}_all', sql)
        self.assertNotIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}__all', sql)


@override_settings(USE_TZ=True, TIME_ZONE='America/New_York')
class TDengineQueryTimestampTimezoneTests(SimpleTestCase):
    """写入时间戳的时区处理测试。"""

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    def test_naive_write_timestamp_uses_project_default_timezone(self, mock_ensure, mock_client):
        """无时区时间戳按项目默认时区写入。"""
        from src.apps.tdengine.query import TDengineQuery

        mock_client.ainsert = AsyncMock(return_value=True)
        timestamp = datetime(2025, 1, 15, 14, 30, 0)
        expected = int(timestamp.replace(tzinfo=ZoneInfo('America/New_York')).timestamp() * 1000)

        original_tz = os.environ.get('TZ')
        try:
            os.environ['TZ'] = 'Asia/Shanghai'
            time.tzset()
            _run_async(TDengineQuery.write_node_usage(
                TEST_NODE_UUID, 50, 1024, 512, 100, 200, 1.5, 2.0, 1.8, timestamp=timestamp
            ))
        finally:
            if original_tz is None:
                os.environ.pop('TZ', None)
            else:
                os.environ['TZ'] = original_tz
            time.tzset()

        sql = mock_client.ainsert.call_args.args[0]
        self.assertIn(f'({expected},', sql)


class TDengineQueryBatchWriteTests(SimpleTestCase):
    """批量写入 write_node_usage_batch 的测试。"""

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    @patch('src.apps.tdengine.query.ensure_cpu_core_subtable', new_callable=AsyncMock)
    @patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock)
    def test_batch_write_all_types(self, mock_net, mock_cpu, mock_node, mock_client):
        """批量写入覆盖使用率、每核与网卡三类数据。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        ts = datetime(2025, 6, 1, 12, 0, 0)
        result = _run_async(TDengineQuery.write_node_usage_batch(
            TEST_NODE_UUID,
            cpu_usage=50, memory_used=1024, swap_used=512,
            disk_io_read=100, disk_io_write=200,
            loadavg_1m=1.5, loadavg_5m=2.0, loadavg_15m=1.8,
            cpu_cores=[{'core_index': 0, 'usage': 75.0}, {'core_index': 1, 'usage': 80.0}],
            network_io={'eth0': {'bytes_sent': 1000, 'bytes_recv': 2000}},
            timestamp=ts,
        ))
        self.assertTrue(result)
        self.assertEqual(mock_client.ainsert.call_count, 3)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    def test_batch_write_no_cores_no_network(self, mock_node, mock_client):
        """无每核与网卡数据时只写入一次。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.write_node_usage_batch(
            TEST_NODE_UUID,
            cpu_usage=50, memory_used=1024, swap_used=512,
            disk_io_read=100, disk_io_write=200,
            loadavg_1m=1.5, loadavg_5m=2.0, loadavg_15m=1.8,
            cpu_cores=[], network_io={},
        ))
        self.assertTrue(result)
        self.assertEqual(mock_client.ainsert.call_count, 1)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    @patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock)
    def test_batch_write_network_io_as_int(self, mock_net, mock_node, mock_client):
        """网卡流量接受整数形态的取值。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.write_node_usage_batch(
            TEST_NODE_UUID,
            cpu_usage=50, memory_used=1024, swap_used=512,
            disk_io_read=100, disk_io_write=200,
            loadavg_1m=1.5, loadavg_5m=2.0, loadavg_15m=1.8,
            cpu_cores=[], network_io={'eth0': 5000},
        ))
        self.assertTrue(result)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    @patch('src.apps.tdengine.query.ensure_network_subtable', new_callable=AsyncMock)
    def test_batch_write_network_all_port_uses_schema_table_name(self, mock_net, mock_node, mock_client):
        """批量写入的 _all 聚合端口使用 schema 表名。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.write_node_usage_batch(
            TEST_NODE_UUID,
            cpu_usage=50, memory_used=1024, swap_used=512,
            disk_io_read=100, disk_io_write=200,
            loadavg_1m=1.5, loadavg_5m=2.0, loadavg_15m=1.8,
            cpu_cores=[],
            network_io={'_all': {'bytes_sent': 1000, 'bytes_recv': 2000}},
        ))
        self.assertTrue(result)
        sql = mock_client.ainsert.call_args_list[-1][0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}_all', sql)
        self.assertNotIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}__all', sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    def test_batch_write_rejects_invalid_network_port_before_insert(self, mock_node, mock_client):
        """非法网卡名在写入前被拒绝（防注入）。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        with self.assertRaises(ValueError):
            _run_async(TDengineQuery.write_node_usage_batch(
                TEST_NODE_UUID,
                cpu_usage=50, memory_used=1024, swap_used=512,
                disk_io_read=100, disk_io_write=200,
                loadavg_1m=1.5, loadavg_5m=2.0, loadavg_15m=1.8,
                cpu_cores=[],
                network_io={'eth0;DROP': {'bytes_sent': 1000, 'bytes_recv': 2000}},
            ))
        mock_node.assert_not_called()
        mock_client.ainsert.assert_not_called()

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    def test_batch_write_failure(self, mock_node, mock_client):
        """批量写入失败时返回 False。"""
        mock_client.ainsert = AsyncMock(return_value=False)
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.write_node_usage_batch(
            TEST_NODE_UUID,
            cpu_usage=50, memory_used=1024, swap_used=512,
            disk_io_read=100, disk_io_write=200,
            loadavg_1m=1.5, loadavg_5m=2.0, loadavg_15m=1.8,
            cpu_cores=[], network_io={},
        ))
        self.assertFalse(result)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.query.ensure_node_subtables', new_callable=AsyncMock)
    @patch('src.apps.tdengine.query.ensure_accelerator_subtable', new_callable=AsyncMock)
    def test_batch_write_accelerators(self, mock_accelerator, mock_node, mock_client):
        """批量写入覆盖加速器数据并创建加速器子表。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.write_node_usage_batch(
            TEST_NODE_UUID,
            cpu_usage=50, memory_used=1024, swap_used=512,
            disk_io_read=100, disk_io_write=200,
            loadavg_1m=1.5, loadavg_5m=2.0, loadavg_15m=1.8,
            cpu_cores=[],
            network_io={},
            accelerators=[{
                'type': 'GPU',
                'vendor': 'NVIDIA',
                'uuid': 'GPU-abc',
                'name': 'NVIDIA A100',
                'usage': 76,
                'memory': {'total': 4096, 'used': 1024, 'usage': 25},
                'temperature': 61,
                'power': 250.5,
            }],
        ))
        self.assertTrue(result)
        self.assertEqual(mock_client.ainsert.call_count, 2)
        mock_accelerator.assert_called_once_with(TEST_NODE_UUID, 'GPU-abc', 'GPU', 'NVIDIA', 'NVIDIA A100')
        sql = mock_client.ainsert.call_args_list[-1][0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_ACCELERATOR}_{TEST_NODE_SAFE}_GPU_abc', sql)
        self.assertIn('76.0', sql)


class TDengineQueryReadTests(SimpleTestCase):
    """查询方法的测试（TDengineQuery.query_* 等）。"""

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_query_node_usage(self, mock_client):
        """节点使用率查询返回行且带 timestamp 字段。"""
        mock_client.aquery = AsyncMock(return_value=[
            {'ts': 1700000000000, 'cpu_usage': 50, 'memory_used': 1024,
             'swap_used': 0, 'disk_io_read': 100, 'disk_io_write': 200,
             'loadavg_1m': 1.0, 'loadavg_5m': 1.5, 'loadavg_15m': 1.2}
        ])
        from src.apps.tdengine.query import TDengineQuery
        rows = _run_async(TDengineQuery.query_node_usage(
            TEST_NODE_UUID, '2025-01-01 00:00:00', '2025-12-31 23:59:59'
        ))
        self.assertEqual(len(rows), 1)
        self.assertIn('timestamp', rows[0])
        self.assertEqual(rows[0]['cpu_usage'], 50)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_query_node_usage_empty(self, mock_client):
        """无数据时返回空列表。"""
        mock_client.aquery = AsyncMock(return_value=[])
        from src.apps.tdengine.query import TDengineQuery
        rows = _run_async(TDengineQuery.query_node_usage(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31'
        ))
        self.assertEqual(len(rows), 0)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_query_cpu_core_usage(self, mock_client):
        """每核使用率查询返回逐核行。"""
        mock_client.aquery = AsyncMock(return_value=[
            {'ts': 1700000000000, 'core_index': 0, 'usage': 75.0},
            {'ts': 1700000000000, 'core_index': 1, 'usage': 80.0},
        ])
        from src.apps.tdengine.query import TDengineQuery
        rows = _run_async(TDengineQuery.query_cpu_core_usage(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31'
        ))
        self.assertEqual(len(rows), 2)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_query_network_usage(self, mock_client):
        """网卡流量查询返回网卡行。"""
        mock_client.aquery = AsyncMock(return_value=[
            {'ts': 1700000000000, 'port_name': 'eth0', 'bytes_sent': 1000, 'bytes_recv': 2000},
        ])
        from src.apps.tdengine.query import TDengineQuery
        rows = _run_async(TDengineQuery.query_network_usage(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31'
        ))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['port_name'], 'eth0')

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_query_accelerator_usage(self, mock_client):
        """加速器使用率查询返回加速器行并带 device_index。"""
        mock_client.aquery = AsyncMock(return_value=[
            {'ts': 1700000000000, 'accelerator_id': 'GPU-abc', 'usage': 76.0, 'device_index': 3},
        ])
        from src.apps.tdengine.query import TDengineQuery
        rows = _run_async(TDengineQuery.query_accelerator_usage(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31'
        ))
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]['accelerator_id'], 'GPU-abc')
        self.assertIn('device_index', mock_client.aquery.call_args.args[0])

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_get_last_node_usage(self, mock_client):
        """返回最近一条节点使用率。"""
        mock_client.aquery = AsyncMock(return_value=[
            {'ts': 1700000000000, 'cpu_usage': 30, 'memory_used': 512,
             'swap_used': 0, 'disk_io_read': 50, 'disk_io_write': 100,
             'loadavg_1m': 0.5, 'loadavg_5m': 0.8, 'loadavg_15m': 0.7}
        ])
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.get_last_node_usage(TEST_NODE_UUID))
        self.assertIsNotNone(result)
        self.assertIn('timestamp', result)
        self.assertEqual(result['cpu_usage'], 30)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_get_last_node_usage_empty(self, mock_client):
        """无数据时返回 None。"""
        mock_client.aquery = AsyncMock(return_value=[])
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.get_last_node_usage(TEST_NODE_UUID))
        self.assertIsNone(result)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_get_last_node_usage_exception(self, mock_client):
        """查询异常时返回 None 不上抛。"""
        mock_client.aquery = AsyncMock(side_effect=Exception('connection error'))
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.get_last_node_usage(TEST_NODE_UUID))
        self.assertIsNone(result)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_has_node_usage_data_true(self, mock_client):
        """有数据时返回 True。"""
        mock_client.aquery = AsyncMock(return_value=[{'count': 5}])
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.has_node_usage_data(TEST_NODE_UUID))
        self.assertTrue(result)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_has_node_usage_data_false_empty(self, mock_client):
        """查询结果为空时返回 False。"""
        mock_client.aquery = AsyncMock(return_value=[])
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.has_node_usage_data(TEST_NODE_UUID))
        self.assertFalse(result)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_has_node_usage_data_false_zero(self, mock_client):
        """计数为 0 时返回 False。"""
        mock_client.aquery = AsyncMock(return_value=[{'count': 0}])
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.has_node_usage_data(TEST_NODE_UUID))
        self.assertFalse(result)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_has_node_usage_data_exception(self, mock_client):
        """查询异常时返回 False。"""
        mock_client.aquery = AsyncMock(side_effect=Exception('error'))
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.has_node_usage_data(TEST_NODE_UUID))
        self.assertFalse(result)


class TDengineQueryPerformanceRecordTests(SimpleTestCase):
    """性能记录查询 query_performance_record 的测试。"""

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_performance_record_all_devices(self, mock_client):
        """查询全部设备时聚合使用率、每核、网络与加速器。"""
        from src.apps.tdengine.query import TDengineQuery
        usage_rows = [{
            'ts': 1700000000000, 'cpu_usage': 50, 'memory_used': 1024,
            'swap_used': 0, 'disk_io_read': 100, 'disk_io_write': 200,
            'loadavg_1m': 1.0, 'loadavg_5m': 1.5, 'loadavg_15m': 1.2,
            'timestamp': '2023-11-14 22:13:20',
        }]
        cpu_rows = [{'ts': 1700000000000, 'core_index': 0, 'usage': 75.0}]
        net_rows = [{'ts': 1700000000000, 'port_name': 'eth0', 'bytes_sent': 1000, 'bytes_recv': 2000}]
        accelerator_rows = [{
            'ts': 1700000000000,
            'accelerator_id': 'GPU-abc',
            'accelerator_type': 'GPU',
            'vendor': 'NVIDIA',
            'name': 'NVIDIA A100',
            'device_index': 3,
            'usage': 76.0,
            'memory_total': 4096,
            'memory_used': 1024,
            'memory_usage': 25.0,
            'temperature': 61.0,
            'power': 250.5,
        }]

        async def mock_query(sql):
            """伪查询：按超级表名分派返回行。"""
            if 'st_node_usage' in sql:
                return usage_rows
            elif 'st_node_cpu_core' in sql:
                return cpu_rows
            elif 'st_node_network' in sql:
                return net_rows
            elif 'st_node_accelerator' in sql:
                return accelerator_rows
            return []

        mock_client.aquery = AsyncMock(side_effect=mock_query)
        result = _run_async(TDengineQuery.query_performance_record(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31',
            device='_all', processor_count=4, memory_total=8192
        ))
        self.assertEqual(len(result), 1)
        item = result[0]
        self.assertIn('cpu_usage', item)
        self.assertIn('memory_total', item)
        self.assertIn('disk_io_read_bytes', item)
        self.assertIn('network_usage', item)
        self.assertIn('system_loadavg', item)
        self.assertIn('accelerator_usage', item)
        self.assertEqual(item['accelerator_usage'][0]['id'], 'GPU-abc')
        # 物理索引必须透传给前端，否则同型号多张卡无法分线。
        self.assertEqual(item['accelerator_usage'][0]['index'], 3)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_performance_record_cpu_only(self, mock_client):
        """仅查询 CPU 时只返回 CPU 指标。"""
        from src.apps.tdengine.query import TDengineQuery
        usage_rows = [{
            'ts': 1700000000000, 'cpu_usage': 50, 'memory_used': 1024,
            'swap_used': 0, 'disk_io_read': 100, 'disk_io_write': 200,
            'loadavg_1m': 1.0, 'loadavg_5m': 1.5, 'loadavg_15m': 1.2,
            'timestamp': '2023-11-14 22:13:20',
        }]

        async def mock_query(sql):
            """伪查询：仅返回使用率行。"""
            if 'st_node_usage' in sql:
                return usage_rows
            return []

        mock_client.aquery = AsyncMock(side_effect=mock_query)
        result = _run_async(TDengineQuery.query_performance_record(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31', device='cpu'
        ))
        self.assertEqual(len(result), 1)
        self.assertIn('cpu_usage', result[0])
        self.assertNotIn('memory_total', result[0])

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_performance_record_network_only_queries_network_not_cpu(self, mock_client):
        """仅查询网络时只查网络表，不查 CPU 与加速器。"""
        from src.apps.tdengine.query import TDengineQuery
        usage_rows = [{
            'ts': 1700000000000, 'cpu_usage': 50, 'memory_used': 1024,
            'swap_used': 0, 'disk_io_read': 100, 'disk_io_write': 200,
            'loadavg_1m': 1.0, 'loadavg_5m': 1.5, 'loadavg_15m': 1.2,
            'timestamp': '2023-11-14 22:13:20',
        }]
        net_rows = [{'ts': 1700000000000, 'port_name': 'eth0', 'bytes_sent': 1000, 'bytes_recv': 2000}]
        queries = []

        async def mock_query(sql):
            """伪查询：记录 SQL 并按表名分派返回行。"""
            queries.append(sql)
            if 'st_node_usage' in sql:
                return usage_rows
            if 'st_node_network' in sql:
                return net_rows
            return []

        mock_client.aquery = AsyncMock(side_effect=mock_query)
        result = _run_async(TDengineQuery.query_performance_record(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31', device='network'
        ))

        self.assertEqual(len(result), 1)
        self.assertIn('network_usage', result[0])
        self.assertNotIn('cpu_usage', result[0])
        self.assertTrue(any('st_node_network' in sql for sql in queries))
        self.assertFalse(any('st_node_cpu_core' in sql for sql in queries))
        self.assertFalse(any('st_node_accelerator' in sql for sql in queries))

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_performance_record_memory_only_does_not_query_detail_tables(self, mock_client):
        """仅查询内存时只返回内存指标，不查明细表。"""
        from src.apps.tdengine.query import TDengineQuery
        usage_rows = [{
            'ts': 1700000000000, 'cpu_usage': 50, 'memory_used': 1024,
            'swap_used': 0, 'disk_io_read': 100, 'disk_io_write': 200,
            'loadavg_1m': 1.0, 'loadavg_5m': 1.5, 'loadavg_15m': 1.2,
            'timestamp': '2023-11-14 22:13:20',
        }]
        queries = []

        async def mock_query(sql):
            """伪查询：记录 SQL 并仅返回使用率行。"""
            queries.append(sql)
            if 'st_node_usage' in sql:
                return usage_rows
            return []

        mock_client.aquery = AsyncMock(side_effect=mock_query)
        result = _run_async(TDengineQuery.query_performance_record(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31', device='memory', memory_total=8192
        ))

        self.assertEqual(result[0]['memory_total'], 8192)
        self.assertEqual(result[0]['memory_used'], 1024)
        self.assertNotIn('cpu_usage', result[0])
        self.assertFalse(any('st_node_cpu_core' in sql for sql in queries))
        self.assertFalse(any('st_node_network' in sql for sql in queries))
        self.assertFalse(any('st_node_accelerator' in sql for sql in queries))

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_performance_record_empty(self, mock_client):
        """无数据时返回空列表。"""
        mock_client.aquery = AsyncMock(return_value=[])
        from src.apps.tdengine.query import TDengineQuery
        result = _run_async(TDengineQuery.query_performance_record(
            TEST_NODE_UUID, '2025-01-01', '2025-12-31'
        ))
        self.assertEqual(result, [])


class _FakeAsyncSession:
    """模拟 aiohttp 异步会话的测试替身，仅记录关闭调用。"""

    def __init__(self):
        """初始化关闭标记。"""
        self.closed = False
        self.close_called = False

    async def close(self):
        """记录关闭调用并置为已关闭。"""
        self.close_called = True
        self.closed = True


class _FakeTDengineResponse:
    """模拟 aiohttp 响应上下文。"""

    async def __aenter__(self):
        """进入异步上下文，返回自身。"""
        return self

    async def __aexit__(self, exc_type, exc, traceback):
        """退出异步上下文，不吞异常。"""
        return False

    async def json(self):
        """返回固定的成功响应体。"""
        return {'code': 0, 'rows': 0}


class _LoopBoundAsyncSession:
    """检测 ClientSession 是否被错误复用到另一个事件循环。"""

    def __init__(self):
        """记录创建时所在事件循环与关闭标记。"""
        self.closed = False
        self.close_called = False
        self.loop = asyncio.get_running_loop()

    def post(self, *_args, **_kwargs):
        """仅允许在绑定循环上调用，否则报错。"""
        if asyncio.get_running_loop() is not self.loop:
            raise RuntimeError('Event loop is closed')
        return _FakeTDengineResponse()

    async def close(self):
        """记录关闭调用并置为已关闭。"""
        self.close_called = True
        self.closed = True


class TDengineClientLifecycleTests(SimpleTestCase):
    """客户端生命周期与会话清理测试。"""

    def test_reconfigure_closes_existing_async_session(self):
        """重新配置时关闭已有异步会话并重置初始化标记。"""
        from src.apps.tdengine.client import TDengineClient

        client = TDengineClient()
        session = _FakeAsyncSession()
        client._async_session = session
        client._initialized = True

        client.reconfigure()

        self.assertTrue(session.close_called)
        self.assertIsNone(client._async_session)
        self.assertFalse(client._initialized)

    def test_areconfigure_closes_existing_async_session(self):
        """异步重新配置时关闭已有异步会话并重置初始化标记。"""
        from src.apps.tdengine.client import TDengineClient

        client = TDengineClient()
        session = _FakeAsyncSession()
        client._async_session = session
        client._initialized = True

        _run_async(client.areconfigure())

        self.assertTrue(session.close_called)
        self.assertIsNone(client._async_session)
        self.assertFalse(client._initialized)

    def test_client_has_no_unused_sync_session_field(self):
        """客户端不再保留未使用的同步会话字段。"""
        from src.apps.tdengine.client import TDengineClient

        client = TDengineClient()

        self.assertFalse(hasattr(client, '_sync_session'))

    def test_async_session_is_not_reused_across_event_loops(self):
        """同步桥接创建新事件循环时必须重建 aiohttp 会话。"""
        from src.apps.tdengine.client import TDengineClient

        client = TDengineClient()
        sessions: list[_LoopBoundAsyncSession] = []

        def make_session():
            """会话工厂：创建并登记伪会话。"""
            session = _LoopBoundAsyncSession()
            sessions.append(session)
            return session

        with patch('src.apps.tdengine.client.aiohttp.ClientSession', side_effect=make_session):
            _run_async(client._raw_aexecute('SELECT 1'))
            _run_async(client._raw_aexecute('SELECT 1'))

        self.assertEqual(len(sessions), 2)
        # 旧循环已随 asyncio.run 结束：不能在当前循环上 await 旧会话 close()
        # （会触发 "Future attached to a different loop"），只能丢弃引用。
        self.assertFalse(sessions[0].close_called)

    def test_stale_session_close_is_scheduled_on_its_own_loop(self):
        """旧循环仍在运行时，旧会话的 close 必须调度回旧循环执行。"""
        import threading

        from src.apps.tdengine.client import TDengineClient

        client = TDengineClient()
        sessions: list[_LoopBoundAsyncSession] = []
        old_loop = asyncio.new_event_loop()

        def make_session():
            """会话工厂：创建并登记伪会话。"""
            session = _LoopBoundAsyncSession()
            sessions.append(session)
            return session

        try:
            # 第一次调用在旧循环上完成（循环尚未启动），绑定会话。
            with patch('src.apps.tdengine.client.aiohttp.ClientSession', side_effect=make_session):
                old_loop.run_until_complete(client._raw_aexecute('SELECT 1'))
            # 启动旧循环线程，使其处于"仍在运行"状态。
            thread = threading.Thread(target=old_loop.run_forever, daemon=True)
            thread.start()
            # 第二次调用切到新循环：旧会话应被替换，close 调度回旧循环。
            with patch('src.apps.tdengine.client.aiohttp.ClientSession', side_effect=make_session):
                _run_async(client._raw_aexecute('SELECT 1'))
            deadline = time.time() + 2
            while time.time() < deadline and not sessions[0].close_called:
                time.sleep(0.05)
            self.assertTrue(sessions[0].close_called)
        finally:
            old_loop.call_soon_threadsafe(old_loop.stop)
            thread.join(timeout=2)

    def test_response_body_raises_for_already_exists_errors(self):
        """响应体为「已存在」类错误时抛出 TDengineQueryError。"""
        from src.apps.tdengine.client import TDengineClient
        from src.apps.tdengine.exceptions import TDengineQueryError

        with self.assertRaises(TDengineQueryError):
            TDengineClient._check_response_body(
                {'code': -1, 'desc': 'Database already exists'},
                'CREATE DATABASE tenon',
            )


class TDengineClientSyncTests(SimpleTestCase):
    """同步方法（execute、query、insert）的测试。"""

    def test_execute_success(self):
        """同步执行成功时返回响应体。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        with patch.object(client, 'aexecute', new=AsyncMock(return_value={'code': 0, 'rows': 1})):
            result = client.execute('SELECT 1')
        self.assertEqual(result['code'], 0)

    def test_query_success(self):
        """同步查询成功时返回行列表。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        with patch.object(client, 'aquery', new=AsyncMock(return_value=[{'ts': 1700000000000, 'val': 42}])):
            result = client.query('SELECT ts, val FROM t')
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['val'], 42)

    def test_query_error_code(self):
        """查询遇错误码时抛出 TDengineQueryError。"""
        from src.apps.tdengine.client import TDengineClient
        from src.apps.tdengine.exceptions import TDengineQueryError
        client = TDengineClient()
        with patch.object(client, 'aquery', new=AsyncMock(side_effect=TDengineQueryError('error'))):
            with self.assertRaises(TDengineQueryError):
                client.query('BAD SQL')

    def test_insert_success(self):
        """同步插入成功时返回 True。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        with patch.object(client, 'ainsert', new=AsyncMock(return_value=True)):
            result = client.insert('INSERT INTO t VALUES (NOW, 1)')
        self.assertTrue(result)

    def test_insert_failure(self):
        """同步插入遇连接错误时上抛异常。"""
        from src.apps.tdengine.client import TDengineClient
        from src.apps.tdengine.exceptions import TDengineConnectionError
        client = TDengineClient()
        with patch.object(client, 'ainsert', new=AsyncMock(side_effect=TDengineConnectionError('refused'))):
            with self.assertRaises(TDengineConnectionError):
                client.insert('INSERT INTO t VALUES (NOW, 1)')

    def test_execute_connection_error(self):
        """同步执行遇连接错误时上抛异常。"""
        from src.apps.tdengine.client import TDengineClient
        from src.apps.tdengine.exceptions import TDengineConnectionError
        client = TDengineClient()
        with patch.object(client, 'aexecute', new=AsyncMock(side_effect=TDengineConnectionError('refused'))):
            with self.assertRaises(TDengineConnectionError):
                client.execute('SELECT 1')

    def test_insert_query_error_returns_false(self):
        """插入软失败时返回 False。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        with patch.object(client, 'ainsert', new=AsyncMock(return_value=False)):
            result = client.insert('INSERT INTO t VALUES (NOW, 1)')
        self.assertFalse(result)

    def test_auth_header(self):
        """认证头使用 Basic 前缀。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        header = client._auth_header()
        self.assertIn('Authorization', header)
        self.assertTrue(header['Authorization'].startswith('Basic '))

    def test_headers(self):
        """请求头同时包含认证与内容类型。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        headers = client._headers()
        self.assertIn('Authorization', headers)
        self.assertIn('Content-Type', headers)

    def test_rest_url(self):
        """基础 REST 地址以 /rest/sql 结尾。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        url = client._rest_url()
        self.assertTrue(url.endswith('/rest/sql'))

    def test_rest_url_with_db(self):
        """带库名的地址包含 /rest/sql/ 路径。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        url = client._rest_url_with_db()
        self.assertIn('/rest/sql/', url)


@override_settings(TDENGINE=TEST_TDENGINE_SETTINGS)
class TDengineClientAsyncTests(SimpleTestCase):
    """异步方法的测试（TDengineClient.a* 系列）。"""

    @patch('src.apps.tdengine.client.TDengineClient._raw_aexecute', new_callable=AsyncMock)
    def test_aquery_success(self, mock_raw):
        """异步查询成功时按列名组装行。"""
        mock_raw.return_value = {
            'code': 0,
            'column_meta': [['ts', 'TIMESTAMP'], ['cpu', 'INT']],
            'data': [[1700000000000, 50]],
        }
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        result = _run_async(client.aquery('SELECT ts, cpu FROM t'))
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['cpu'], 50)

    @patch('src.apps.tdengine.client.TDengineClient._raw_aexecute', new_callable=AsyncMock)
    def test_aquery_error_returns_empty(self, mock_raw):
        """异步查询遇错误码时返回空列表。"""
        mock_raw.return_value = {'code': -1, 'desc': 'error'}
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        result = _run_async(client.aquery('BAD SQL'))
        self.assertEqual(result, [])

    @patch('src.apps.tdengine.client.TDengineClient._raw_aexecute', new_callable=AsyncMock)
    def test_ainsert_success(self, mock_raw):
        """异步插入成功时返回 True。"""
        mock_raw.return_value = {'code': 0, 'rows': 1}
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        result = _run_async(client.ainsert('INSERT INTO t VALUES (NOW, 1)'))
        self.assertTrue(result)

    @patch('src.apps.tdengine.client.TDengineClient._raw_aexecute', new_callable=AsyncMock)
    def test_ainsert_failure(self, mock_raw):
        """异步插入失败时返回 False。"""
        from src.apps.tdengine.exceptions import TDengineQueryError
        mock_raw.side_effect = TDengineQueryError('insert failed')
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        result = _run_async(client.ainsert('INSERT INTO t VALUES (NOW, 1)'))
        self.assertFalse(result)

    @patch('src.apps.tdengine.client.TDengineClient.aquery', new_callable=AsyncMock)
    def test_health_check_success(self, mock_aquery):
        """健康检查成功时返回 True。"""
        mock_aquery.return_value = [{'server_version()': '3.0'}]
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        result = _run_async(client.health_check())
        self.assertTrue(result)

    @patch('src.apps.tdengine.client.TDengineClient.aquery', new_callable=AsyncMock)
    def test_health_check_failure(self, mock_aquery):
        """健康检查异常时返回 False。"""
        mock_aquery.side_effect = Exception('connection error')
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        result = _run_async(client.health_check())
        self.assertFalse(result)

    @patch('src.apps.tdengine.client.TDengineClient._raw_aexecute', new_callable=AsyncMock)
    def test_ensure_database(self, mock_raw):
        """建库时执行 CREATE DATABASE 等两条语句。"""
        mock_raw.return_value = {'code': 0}
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        _run_async(client.ensure_database())
        self.assertEqual(mock_raw.call_count, 2)
        first_sql = mock_raw.call_args_list[0][0][0]
        self.assertIn('CREATE DATABASE', first_sql)

    @patch('src.apps.tdengine.client.TDengineClient.ensure_database', new_callable=AsyncMock)
    @patch('src.apps.tdengine.schema.ensure_stables', new_callable=AsyncMock)
    def test_ensure_initialized(self, mock_stables, mock_db):
        """首次初始化后置位标志并建库。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        client._initialized = False
        _run_async(client.ensure_initialized())
        self.assertTrue(client._initialized)
        mock_db.assert_called_once()

    @patch('src.apps.tdengine.client.TDengineClient.ensure_database', new_callable=AsyncMock)
    def test_ensure_initialized_already_done(self, mock_db):
        """已初始化时跳过建库。"""
        from src.apps.tdengine.client import TDengineClient
        client = TDengineClient()
        client._initialized = True
        _run_async(client.ensure_initialized())
        mock_db.assert_not_called()


class TDengineSchemaTests(SimpleTestCase):
    """建表（schema）辅助函数的测试。"""

    def test_subtable_key(self):
        """子表缓存键由超表名与子表名拼接。"""
        from src.apps.tdengine.schema import _subtable_key
        result = _subtable_key('st_node_usage', f'{TD_SUBTABLE_NODE_USAGE}_abc')
        self.assertEqual(result, f'st_node_usage:{TD_SUBTABLE_NODE_USAGE}_abc')

    def test_get_stable_definition_valid(self):
        """已知超表名返回建表定义。"""
        from src.apps.tdengine.schema import get_stable_definition
        defn = get_stable_definition('st_node_usage')
        self.assertIsNotNone(defn)
        self.assertIn('sql', defn)

    def test_get_stable_definition_invalid(self):
        """未知超表名返回 None。"""
        from src.apps.tdengine.schema import get_stable_definition
        defn = get_stable_definition('nonexistent')
        self.assertIsNone(defn)

    def test_plugin_metric_schema_quotes_reserved_identifiers(self) -> None:
        """通用插件指标表必须引用所有 TDengine 保留字字段。"""
        from src.apps.tdengine.schema import get_stable_definition

        definition = get_stable_definition('st_plugin_metric')

        self.assertIsNotNone(definition)
        self.assertIn('`partition` INT', definition['sql'])
        self.assertIn('`stream` NCHAR(80)', definition['sql'])

    def test_api_call_count_schema_uses_path_tag_per_subtable(self) -> None:
        """调用计数超表以 path 为 tag 分表。"""
        from src.apps.tdengine.schema import get_stable_definition

        definition = get_stable_definition('st_api_call_count')

        self.assertIsNotNone(definition)
        self.assertIn('`count` BIGINT', definition['sql'])
        self.assertIn('path NCHAR(256)', definition['sql'])
        self.assertEqual(definition['tag_template'], '(path)')

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_stables(self, mock_client):
        """建超表时对每个定义执行一次 DDL。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        mock_client.aquery = AsyncMock(return_value=[{'field': 'device_index'}])
        from src.apps.tdengine.schema import ensure_stables
        _run_async(ensure_stables())
        from src.apps.tdengine.schema import _STABLE_DEFINITIONS
        self.assertEqual(mock_client.aexecute.call_count, len(_STABLE_DEFINITIONS))

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_stables_adds_accelerator_device_index_to_existing_schema(self, mock_client):
        """既有 schema 缺列时补齐 device_index。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        mock_client.aquery = AsyncMock(return_value=[{'field': 'ts'}, {'field': 'usage'}])
        from src.apps.tdengine.schema import ensure_stables, _STABLE_DEFINITIONS

        _run_async(ensure_stables())

        self.assertEqual(mock_client.aexecute.call_count, len(_STABLE_DEFINITIONS) + 1)
        self.assertEqual(
            mock_client.aexecute.call_args.args[0],
            'ALTER STABLE st_node_accelerator ADD COLUMN device_index INT',
        )

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_node_subtables(self, mock_client):
        """创建节点使用率子表。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        from src.apps.tdengine.schema import ensure_node_subtables
        _run_async(ensure_node_subtables(TEST_NODE_UUID))
        sql = mock_client.aexecute.call_args[0][0]
        self.assertIn('CREATE TABLE IF NOT EXISTS', sql)
        self.assertIn(f'{TD_SUBTABLE_NODE_USAGE}_{TEST_NODE_SAFE}', sql)

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_cpu_core_subtable(self, mock_client):
        """创建指定核的 CPU 子表。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        from src.apps.tdengine.schema import ensure_cpu_core_subtable
        _run_async(ensure_cpu_core_subtable(TEST_NODE_UUID, 2))
        sql = mock_client.aexecute.call_args[0][0]
        self.assertIn(f'd_node_cpu_core_{TEST_NODE_SAFE}_2', sql)

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_network_subtable(self, mock_client):
        """创建指定网卡的网络子表。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        from src.apps.tdengine.schema import ensure_network_subtable
        _run_async(ensure_network_subtable(TEST_NODE_UUID, 'eth0'))
        sql = mock_client.aexecute.call_args[0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}_eth0', sql)

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_network_subtable_all_port_matches_query_name(self, mock_client):
        """聚合端口子表名与查询侧命名一致。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        from src.apps.tdengine.schema import ensure_network_subtable, network_subtable_name
        _run_async(ensure_network_subtable(TEST_NODE_UUID, '_all'))
        sql = mock_client.aexecute.call_args[0][0]
        expected = network_subtable_name(TEST_NODE_UUID, '_all')
        self.assertEqual(network_subtable_name(TEST_NODE_UUID, '_all'), expected)
        self.assertTrue(expected.startswith(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}_all_'))
        self.assertEqual(len(expected.rsplit('_', 1)[-1]), 16)
        self.assertIn(expected, sql)
        self.assertNotIn(f'{TD_SUBTABLE_NODE_NETWORK}_{TEST_NODE_SAFE}__all', sql)

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_accelerator_subtable(self, mock_client):
        """创建指定加速器的子表。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        from src.apps.tdengine.schema import ensure_accelerator_subtable
        _run_async(ensure_accelerator_subtable(TEST_NODE_UUID, 'GPU-abc', 'GPU', 'NVIDIA', 'NVIDIA A100'))
        sql = mock_client.aexecute.call_args[0][0]
        self.assertIn(f'{TD_SUBTABLE_NODE_ACCELERATOR}_{TEST_NODE_SAFE}_GPU_abc', sql)
        self.assertIn('st_node_accelerator', sql)

    @patch('src.apps.tdengine.schema.tdengine_client')
    def test_ensure_subtable_caches(self, mock_client):
        """子表创建结果被缓存，重复调用不再执行 DDL。"""
        mock_client.aexecute = AsyncMock(return_value={'code': 0})
        from src.apps.tdengine.schema import ensure_subtable, _SUBTABLE_CREATED
        _SUBTABLE_CREATED.pop('st_node_usage:d_node_usage_cache_test', None)
        _run_async(ensure_subtable('st_node_usage', f'{TD_SUBTABLE_NODE_USAGE}_cache_test', "('uuid')"))
        call_count = mock_client.aexecute.call_count
        _run_async(ensure_subtable('st_node_usage', f'{TD_SUBTABLE_NODE_USAGE}_cache_test', "('uuid')"))
        self.assertEqual(mock_client.aexecute.call_count, call_count)


class TDengineAcceleratorProcessTests(SimpleTestCase):
    """按进程加速器采样的写入与查询。"""

    @staticmethod
    def _sample(**overrides):
        """构造一条按进程加速器采样数据（可覆盖字段）。"""
        sample = {
            'accelerator_id': 'gpu-0',
            'pid': 4242,
            'container_id': 'abc123',
            'process_start_time_ns': 1_700_000_000_000_000_000,
            'ts': 1_700_000_030_000,
            'gpu_mem_used_bytes': 2_048,
            'sm_util_pct': 55.5,
            'enc_util_pct': 1.0,
            'dec_util_pct': 2.0,
            'job_id_hint': 'job-abc',
        }
        sample.update(overrides)
        return sample

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.schema.ensure_accelerator_process_subtable', new_callable=AsyncMock)
    def test_write_batch_inserts_all_samples(self, mock_ensure, mock_client):
        """批量写入全部合法采样并逐条建子表。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery

        written = _run_async(TDengineQuery.write_accelerator_process_batch(
            TEST_NODE_UUID, [self._sample(), self._sample(pid=4243)],
        ))

        self.assertEqual(written, 2)
        self.assertEqual(mock_ensure.await_count, 2)
        sql = mock_client.ainsert.call_args[0][0]
        self.assertIn('INSERT INTO ', sql)
        self.assertIn('job-abc', sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.schema.ensure_accelerator_process_subtable', new_callable=AsyncMock)
    def test_write_batch_skips_missing_process_start_time(self, mock_ensure, mock_client):
        """缺少 process_start_time_ns 的样本必须跳过，避免 PID 复用误归属。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery

        broken = self._sample()
        broken.pop('process_start_time_ns')
        written = _run_async(TDengineQuery.write_accelerator_process_batch(
            TEST_NODE_UUID, [broken, self._sample()],
        ))

        self.assertEqual(written, 1)
        self.assertEqual(mock_ensure.await_count, 1)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_write_batch_skips_non_dict_and_invalid(self, mock_client):
        """跳过非字典与非法采样，不触发写入。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery

        written = _run_async(TDengineQuery.write_accelerator_process_batch(
            TEST_NODE_UUID,
            ['not-a-dict', self._sample(pid=0), self._sample(ts=0)],
        ))

        self.assertEqual(written, 0)
        mock_client.ainsert.assert_not_called()

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_write_batch_escapes_job_id_hint(self, mock_client):
        """任务提示字段中的单引号被正确转义。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery
        with patch('src.apps.tdengine.schema.ensure_accelerator_process_subtable', new_callable=AsyncMock):
            _run_async(TDengineQuery.write_accelerator_process_batch(
                TEST_NODE_UUID, [self._sample(job_id_hint="job'OR'1'='1")],
            ))

        sql = mock_client.ainsert.call_args[0][0]
        self.assertIn("job''OR''1''=''1", sql)

    @patch('src.apps.tdengine.query.tdengine_client')
    @patch('src.apps.tdengine.schema.ensure_accelerator_process_subtable', new_callable=AsyncMock)
    def test_write_batch_drops_non_finite_values(self, mock_ensure, mock_client):
        """非有限值（NaN/Inf）不得进入 SQL，否则 TDengine 会拒绝整批写入。"""
        mock_client.ainsert = AsyncMock(return_value=True)
        from src.apps.tdengine.query import TDengineQuery

        _run_async(TDengineQuery.write_accelerator_process_batch(
            TEST_NODE_UUID,
            [self._sample(sm_util_pct=float('nan'), enc_util_pct=float('inf'))],
        ))

        sql = mock_client.ainsert.call_args[0][0]
        self.assertNotIn('nan', sql.lower())
        self.assertNotIn('inf', sql.lower())

    def test_ingest_handler_is_registered(self):
        """面板侧入队的任务类型必须有真实 handler，否则样本永远丢在队列里。"""
        import src.apps.workers.handlers  # noqa: F401 — 触发注册
        from src.apps.workers.task_queue import get_handler

        handler = get_handler('telemetry:ingest_per_process_gpu')
        self.assertIsNotNone(handler)

    def test_ingest_handler_validates_payload(self):
        """入队 handler 校验载荷，非法输入抛 ValueError。"""
        import src.apps.workers.handlers  # noqa: F401
        from src.apps.workers.task_queue import get_handler

        handler = get_handler('telemetry:ingest_per_process_gpu')
        with self.assertRaises(ValueError):
            handler({'node_uuid': '', 'samples': []})
        with self.assertRaises(ValueError):
            handler({'node_uuid': TEST_NODE_UUID, 'samples': []})
        with self.assertRaises(ValueError):
            handler({'node_uuid': TEST_NODE_UUID, 'samples': [], 'extra': 1})


class TDenginePerformanceDownsamplingAndConcurrencyTests(SimpleTestCase):
    """验证性能记录降采样区间、并发查询、轻量 fallback EXISTS 与会话清理。"""

    def test_select_downsample_interval_tiers(self):
        """按时间跨度选择降采样区间档位。"""
        from src.apps.tdengine.query import _select_downsample_interval

        base = 1_700_000_000_000
        self.assertEqual(_select_downsample_interval(base, base + 3600_000), (None, None))
        self.assertEqual(_select_downsample_interval(base, base + 2 * 3600_000), (None, None))
        self.assertEqual(_select_downsample_interval(base, base + 6 * 3600_000), ('1m', 60_000))
        self.assertEqual(_select_downsample_interval(base, base + 24 * 3600_000), ('5m', 300_000))
        self.assertEqual(_select_downsample_interval(base, base + 72 * 3600_000), ('30m', 1_800_000))
        self.assertEqual(_select_downsample_interval(base, base + 14 * 24 * 3600_000), ('2h', 7_200_000))

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_query_performance_record_uses_interval_and_runs_concurrently(self, mock_client):
        """长跨度查询使用降采样区间且多指标并发。"""
        from src.apps.tdengine.query import TDengineQuery

        queries: list[str] = []
        in_flight = 0
        max_in_flight = 0

        async def mock_aquery(sql):
            """伪查询：统计并发度并按表名分派返回行。"""
            nonlocal in_flight, max_in_flight
            queries.append(sql)
            in_flight += 1
            max_in_flight = max(max_in_flight, in_flight)
            await asyncio.sleep(0.02)
            in_flight -= 1
            if 'st_node_usage' in sql:
                return [{
                    'ts': 1700000100000, 'cpu_usage': 50.4, 'memory_used': 1024.0,
                    'swap_used': 0.0, 'disk_io_read': 100.0, 'disk_io_write': 200.0,
                    'loadavg_1m': 1.0, 'loadavg_5m': 1.5, 'loadavg_15m': 1.2,
                }]
            if 'st_node_cpu_core' in sql:
                return [{'ts': 1700000100000, 'core_index': 0, 'usage': 45.5}]
            if 'st_node_network' in sql:
                return [{'ts': 1700000100000, 'port_name': 'eth0', 'bytes_sent': 123.6, 'bytes_recv': 456.2}]
            if 'st_node_accelerator' in sql:
                return [{
                    'ts': 1700000100000, 'accelerator_id': 'gpu0', 'accelerator_type': 'GPU',
                    'vendor': 'NVIDIA', 'name': 'A100', 'device_index': 0, 'usage': 80.0,
                    'memory_total': 8192, 'memory_used': 4096.0, 'memory_usage': 50.0,
                    'temperature': 60.0, 'power': 200.0,
                }]
            return []

        mock_client.aquery = AsyncMock(side_effect=mock_aquery)
        result = _run_async(TDengineQuery.query_performance_record(
            TEST_NODE_UUID,
            '2026-07-13T00:00:00+00:00',
            '2026-07-14T00:00:00+00:00',
            device='_all',
            processor_count=4,
            memory_total=8192,
        ))

        self.assertEqual(len(queries), 4)
        self.assertGreaterEqual(max_in_flight, 2, '4 个指标查询应并发执行而非串行')
        for sql in queries:
            self.assertIn('INTERVAL(5m)', sql)
        self.assertEqual(len(result), 1)
        self.assertEqual(result[0]['cpu_usage'], 50)
        self.assertEqual(result[0]['network_usage'][0]['bytes_sent'], 124)
        self.assertEqual(result[0]['accelerator_usage'][0]['memory']['used'], 4096)

    @patch('src.apps.tdengine.query.tdengine_client')
    def test_query_performance_record_short_span_skips_interval(self, mock_client):
        """短跨度查询不使用降采样区间。"""
        from src.apps.tdengine.query import TDengineQuery

        queries: list[str] = []

        async def mock_aquery(sql):
            """伪查询：记录 SQL 并返回空行。"""
            queries.append(sql)
            return []

        mock_client.aquery = AsyncMock(side_effect=mock_aquery)
        _run_async(TDengineQuery.query_performance_record(
            TEST_NODE_UUID,
            '2026-07-14T00:00:00+00:00',
            '2026-07-14T01:00:00+00:00',
            device='cpu',
        ))
        self.assertEqual(len(queries), 2)
        for sql in queries:
            self.assertNotIn('INTERVAL(', sql)

    def test_read_with_fallback_skips_full_scan_when_exists_false(self):
        """存在性检查为假时跳过降级表全扫。"""
        from src.apps.tdengine.query import _read_with_fallback

        called = {'fallback_read': 0, 'exists': 0}

        async def ok_read():
            """成功读路径：返回单行数据。"""
            return [{'ts': 1700000000000, 'cpu_usage': 42}]

        def exists_check():
            """存在性检查哨兵：计数并返回 False。"""
            called['exists'] += 1
            return False

        def fallback_read():
            """降级读哨兵：计数并返回降级行。"""
            called['fallback_read'] += 1
            return [{'ts': 1700000001000, 'cpu_usage': 99}]

        rows = _run_async(_read_with_fallback(
            ok_read, fallback_read, reason='test', fallback_exists=exists_check,
        ))
        self.assertEqual(called['exists'], 1)
        self.assertEqual(called['fallback_read'], 0)
        self.assertEqual(rows, [{'ts': 1700000000000, 'cpu_usage': 42}])

    def test_close_for_current_loop_closes_only_bound_loop_session(self):
        """仅关闭绑定到当前循环的会话。"""
        from src.apps.tdengine.client import TDengineClient

        client = TDengineClient()
        session = _FakeAsyncSession()

        async def _run_test():
            """绑定会话到当前循环后执行关闭。"""
            client._async_session = session
            client._async_session_loop = asyncio.get_running_loop()
            await client.close_for_current_loop()

        _run_async(_run_test())
        self.assertTrue(session.close_called)
        self.assertIsNone(client._async_session)
