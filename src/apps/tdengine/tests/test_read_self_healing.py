"""本文件测试 TDengine 读取路径自愈与门面收口。

背景（真实故障）：
- 容器内 TDengine 已配置但 ``taosd`` 挂掉，REST 端点连接被重置；
- 此时 Redis 里没有 ``tdengine_degraded`` 键（没有节点在写遥测，写入路径
  从未失败过），``degradation.current_mode().use_fallback`` 为 False；
- 旧实现的读方法只在"状态键已置位"时才读降级表，否则直接抛连接异常，
  于是大屏趋势、插件图表全空——即使降级表里明明有数据。

本文件锁定的契约：**读路径必须在连接异常时自愈**（标记降级 + 立即改读
主库降级表），与写入路径同口径。

覆盖：
- ``_read_with_fallback`` / ``_write_single_with_fallback`` 原语；
- ``query_node_usage`` / ``query_cpu_core_usage`` / ``query_network_usage``
  / ``query_accelerator_usage`` / ``get_last_node_usage`` /
  ``get_latest_usage_for_nodes`` / ``has_node_usage_data`` 的自愈；
- 多节点门面接口（``query_node_usage_multi`` / ``query_network_usage_multi``）
  的三态分流与带连字符 UUID 透传；
- 写方法在连接异常时补写降级表；
- ``ValueError``（参数校验错误）不得被降级吞掉。
"""

from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone as datetime_timezone
from threading import Event
from unittest.mock import patch

import pytest
from django.core.cache import cache
from django.test import SimpleTestCase, TransactionTestCase, override_settings

from src.apps.tdengine import degradation
from src.apps.tdengine.models import TelemetryNetworkUsage, TelemetryNodeUsage
from src.apps.tdengine.query import (
    TDengineQuery,
    _parse_to_ms,
    _read_with_fallback,
    _write_single_with_fallback,
)
from src.apps.tdengine.client import TDengineConnectionError
from src.util.cache_keys import CACHE_KEY_TDENGINE_DEGRADED

NODE_UUID = 'aaaa1111-2222-3333-4444-555555555555'
OTHER_UUID = 'bbbb2222-3333-4444-5555-666666666666'
TS_MS = 1_799_000_000_000
WINDOW_START = TS_MS - 60_000
WINDOW_END = TS_MS + 60_000


def _run(coro):
    """在同步测试里跑一个协程。"""
    return asyncio.run(coro)


def _clear_degraded_key():
    """清掉降级状态键，模拟"从没失败过"的干净状态。"""
    try:
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
    except Exception:
        pass


class TestParseToMsAcceptsMilliseconds(SimpleTestCase):
    """解析函数 _parse_to_ms 必须同时接受毫秒整数与 ISO 字符串。

    大屏趋势把窗口边界算成毫秒 int 再传给门面；旧实现只走
    ``datetime_to_unix_milliseconds``，对 int 直接抛 ValueError，
    导致新门面接口一上线就 500。
    """

    def test_accepts_millisecond_numbers(self):
        """毫秒数字与数字字符串都原样返回（不重复换算）。"""
        for value in (TS_MS, float(TS_MS), str(TS_MS)):
            assert _parse_to_ms(value) == TS_MS

    def test_accepts_iso_string(self):
        """按项目时区将 ISO 字符串解析为毫秒。"""
        assert _parse_to_ms('2026-11-14 00:00:00') > 0

    def test_rejects_empty_and_non_positive(self):
        """空值、非正数与布尔值明确报错，不静默当成 0。"""
        for bad in (None, '', 0, -1, True, False):
            with pytest.raises(ValueError):
                _parse_to_ms(bad)

    def test_rejects_garbage_string(self):
        """无法解析的字符串报错。"""
        with pytest.raises(ValueError):
            _parse_to_ms('not-a-time')


class TestReadWithFallbackPrimitive(SimpleTestCase):
    """读降级原语的异常语义。"""

    def test_returns_tdengine_rows_when_read_succeeds(self):
        """读取成功时返回 TDengine 数据、不再读降级表。"""

        async def ok_read():
            """成功读路径：返回 TDengine 行。"""
            return [{'ts': 1, 'cpu_usage': 50}]

        def fail_fallback():
            """降级路径哨兵：成功读时绝不应被调用。"""
            raise AssertionError('不应读降级表')

        rows = _run(_read_with_fallback(ok_read, fail_fallback, reason='x'))
        assert rows == [{'ts': 1, 'cpu_usage': 50}]

    def test_connection_error_triggers_fallback_and_marks_degraded(self):
        """连接异常 → 标记降级 + 返回降级表数据。"""
        _clear_degraded_key()

        async def bad_read():
            """坏读路径：模拟连接被重置。"""
            raise TDengineConnectionError('Connection reset by peer')

        rows = _run(_read_with_fallback(bad_read, lambda: [{'ts': 2}], reason='测试查询失败'))

        assert rows == [{'ts': 2}]
        assert degradation.current_mode().degraded is True
        _clear_degraded_key()

    def test_value_error_is_not_swallowed(self):
        """参数校验错误必须上抛，不能被降级掩盖成空数据。"""

        async def bad_read():
            """坏读路径：模拟参数校验错误。"""
            raise ValueError('无效的 node_uuid 格式')

        with pytest.raises(ValueError):
            _run(_read_with_fallback(bad_read, lambda: [], reason='x'))

    def test_both_paths_failing_returns_empty_list(self):
        """两条路径都失败时返回空列表，不向上抛（读失败不该中断渲染）。"""

        async def bad_read():
            """坏读路径：模拟连接中断。"""
            raise TDengineConnectionError('down')

        def bad_fallback():
            """坏降级路径：模拟主库锁住。"""
            raise RuntimeError('db locked')

        assert _run(_read_with_fallback(bad_read, bad_fallback, reason='x')) == []
        _clear_degraded_key()


class TestWriteSingleWithFallbackPrimitive(SimpleTestCase):
    """单条写降级原语的异常语义。"""

    def test_success_does_not_touch_fallback(self):
        """成功写入时不写降级表。"""

        async def ok_write():
            """成功写路径：返回 True。"""
            return True

        def fail_fallback():
            """降级路径哨兵：成功写时绝不应被调用。"""
            raise AssertionError('不应写降级表')

        assert _run(_write_single_with_fallback(ok_write, fail_fallback, reason='x')) is True

    def test_connection_error_writes_fallback(self):
        """连接异常 → 标记降级 + 补写降级表。"""
        _clear_degraded_key()
        called = {'hit': False}

        async def bad_write():
            """坏写路径：模拟连接中断。"""
            raise TDengineConnectionError('down')

        def fb():
            """降级补写哨兵：记录是否被调用。"""
            called['hit'] = True

        assert _run(_write_single_with_fallback(bad_write, fb, reason='x')) is True
        assert called['hit'] is True
        assert degradation.current_mode().degraded is True
        _clear_degraded_key()

    def test_timeout_triggers_fallback(self):
        """超时属于连接类失败，必须补写降级表。

        aiohttp 的 ClientTimeout 抛 asyncio.TimeoutError（MRO 为
        TimeoutError→OSError→Exception），既不是 aiohttp.ClientError 也不是
        TDengineQueryError。若不做显式归类，taosd 挂死（端口可连但不响应）
        时写入会静默丢数据。
        """
        _clear_degraded_key()
        called = {'hit': False}

        async def timeout_write():
            """超时写路径：模拟总超时。"""
            raise TimeoutError('total timeout')

        def fb():
            """降级补写哨兵：记录是否被调用。"""
            called['hit'] = True

        try:
            assert _run(_write_single_with_fallback(timeout_write, fb, reason='x')) is True
            assert called['hit'] is True, '超时必须补写降级表'
            assert degradation.current_mode().degraded is True
        finally:
            _clear_degraded_key()

    def test_non_connection_failure_still_writes_fallback(self):
        """非连接类失败（DDL 权限/库被重建）也必须补写降级表。

        这是「数据不能丢」的底线：TDengine 本身活着，只是这次 schema 或
        权限有问题。修复前这种失败被直接 ``return False``，数据既不入
        时序库也不入降级表 —— 两端都没有，静默丢失。
        """
        from src.apps.tdengine.exceptions import TDengineSchemaError

        _clear_degraded_key()
        called = {'hit': False}

        async def ddl_boom():
            """DDL 失败路径：模拟权限拒绝。"""
            raise TDengineSchemaError('Permission denied')

        def fb():
            """降级补写哨兵：记录是否被调用。"""
            called['hit'] = True

        try:
            assert _run(_write_single_with_fallback(ddl_boom, fb, reason='x')) is True
            assert called['hit'] is True, '非连接类失败同样必须补写降级表'
            assert degradation.current_mode().degraded is False, (
                'TDengine 本身健康，不应置全局降级'
            )
        finally:
            _clear_degraded_key()

    def test_soft_false_now_writes_fallback(self):
        """在 TDengine 返回软失败 False 时必须补写降级表。

        ainsert 只对纯 SQL 错误返回 False，此时数据没进 TDengine；
        若不再补写，这条数据就彻底消失。
        """
        _clear_degraded_key()
        called = {'hit': False}

        async def soft_false():
            """软失败路径：返回 False（未进 TDengine）。"""
            return False

        def fb():
            """降级补写哨兵：记录是否被调用。"""
            called['hit'] = True

        assert _run(_write_single_with_fallback(soft_false, fb, reason='x')) is True
        assert called['hit'] is True, '软失败同样会丢数据，必须补写'


@pytest.mark.django_db
@override_settings(TDENGINE={
    'URL': 'http://127.0.0.1:1', 'USER': 'root', 'PASSWORD': 'x',
    'DATABASE': 'sm', 'KEEP_DAYS': 180,
})
class TestReadMethodsSelfHealOnConnectionError(TransactionTestCase):
    """各读方法在「已配置但不可达」时必须自愈读降级表。

    ``override_settings`` 钉住 TDengine "已配置" 前提：开发者本机
    ``data/config.json`` 与干净 CI 的默认配置不同，不钉住会让这批用例
    在干净检出上一律走 ``use_fallback`` 分支、``degraded`` 恒 False，
    从而 7 个用例集体失败（且 NameError 之类的缺陷被掩盖）。
    """

    def setUp(self):
        """清空遥测降级表与降级状态键，并置入基准数据。"""
        TelemetryNodeUsage.objects.all().delete()
        TelemetryNetworkUsage.objects.all().delete()
        _clear_degraded_key()
        TelemetryNodeUsage.objects.create(
            node_uuid=NODE_UUID, ts=TS_MS, cpu_usage=37, memory_used=2048,
            swap_used=0, disk_io_read=1024, disk_io_write=2048,
            loadavg_1m=1.1, loadavg_5m=0.8, loadavg_15m=0.5,
        )
        TelemetryNetworkUsage.objects.create(
            node_uuid=NODE_UUID, ts=TS_MS, port_name='eth0',
            bytes_sent=100, bytes_recv=200,
        )

    def tearDown(self):
        """清理降级表与降级状态键，并调用父类 tearDown。"""
        TelemetryNodeUsage.objects.all().delete()
        TelemetryNetworkUsage.objects.all().delete()
        _clear_degraded_key()
        super().tearDown()

    def _assert_self_healed(self):
        """连接异常后降级键必须被置位（证明自愈发生过）。"""
        try:
            assert degradation.current_mode().degraded is True
        finally:
            # 断言失败也必须清键，否则污染后续用例。
            _clear_degraded_key()

    def test_query_node_usage_reads_fallback_after_connection_error(self):
        """节点使用率查询异常 → 降级表行返回。"""
        with patch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineConnectionError('Connection reset by peer'),
        ):
            rows = _run(TDengineQuery.query_node_usage(NODE_UUID, WINDOW_START, WINDOW_END))

        assert len(rows) == 1
        assert rows[0]['cpu_usage'] == 37
        assert rows[0]['timestamp']
        self._assert_self_healed()

    def test_query_network_usage_reads_fallback_after_connection_error(self):
        """网卡流量查询异常 → 降级表行返回。"""
        with patch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineConnectionError('down'),
        ):
            rows = _run(TDengineQuery.query_network_usage(NODE_UUID, WINDOW_START, WINDOW_END))

        assert len(rows) == 1
        assert rows[0]['bytes_sent'] == 100
        self._assert_self_healed()

    def test_get_last_node_usage_reads_fallback_after_connection_error(self):
        """最近一条使用率查询异常 → 降级表最近行返回（不再恒 None）。"""
        with patch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineConnectionError('down'),
        ):
            row = _run(TDengineQuery.get_last_node_usage(NODE_UUID))

        assert row is not None
        assert row['cpu_usage'] == 37
        self._assert_self_healed()

    def test_get_latest_usage_for_nodes_reads_fallback_after_connection_error(self):
        """批量最新值查询异常 → 降级表字典返回（不再恒空）。"""
        with patch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineConnectionError('down'),
        ):
            result = _run(TDengineQuery.get_latest_usage_for_nodes([NODE_UUID]))

        assert list(result) == [NODE_UUID]
        assert result[NODE_UUID]['cpu_usage'] == 37
        self._assert_self_healed()

    def test_has_node_usage_data_reads_fallback_after_connection_error(self):
        """存在性查询异常 → 降级表判定为有数据（不再恒 False）。"""
        with patch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineConnectionError('down'),
        ):
            assert _run(TDengineQuery.has_node_usage_data(NODE_UUID)) is True
        self._assert_self_healed()

    def test_unknown_node_reports_no_data_in_degraded_mode(self):
        """降级态下查没有数据的节点必须返回 False，不能靠异常兜底成 True。"""
        degradation.mark_degraded('测试')
        try:
            assert _run(TDengineQuery.has_node_usage_data(OTHER_UUID)) is False
        finally:
            _clear_degraded_key()

    def test_get_latest_usage_for_nodes_degraded_direct_read(self):
        """降级态直读分支必须可用（此前引用了未定义名，必抛 NameError）。

        这条用例专门覆盖 ``use_fallback=True`` 的直读分支——之前只测了
        "连接异常后自愈" 那条路径，漏掉了状态键已置位时的直读，导致
        ``_fallback_latest_map`` 的 NameError 一直没被发现。
        """
        degradation.mark_degraded('测试')
        try:
            result = _run(TDengineQuery.get_latest_usage_for_nodes([NODE_UUID]))
        finally:
            _clear_degraded_key()

        assert list(result) == [NODE_UUID]
        assert result[NODE_UUID]['cpu_usage'] == 37

    def test_query_node_usage_degraded_direct_read(self):
        """降级态直读分支返回行（覆盖 use_fallback 分支本身）。"""
        degradation.mark_degraded('测试')
        try:
            rows = _run(TDengineQuery.query_node_usage(NODE_UUID, WINDOW_START, WINDOW_END))
        finally:
            _clear_degraded_key()

        assert len(rows) == 1
        assert rows[0]['cpu_usage'] == 37

    def test_numeric_string_window_works_in_degraded_mode(self):
        """数字字符串窗口在降级态同样可用。

        非降级路径的 ``_parse_to_ms`` 接受数字字符串；若降级路径不接受，
        同一请求会在 TDengine 故障瞬间从"有数据"变成 500/空图。
        """
        degradation.mark_degraded('测试')
        try:
            rows = _run(TDengineQuery.query_node_usage(
                NODE_UUID, str(WINDOW_START), str(WINDOW_END),
            ))
        finally:
            _clear_degraded_key()

        assert len(rows) == 1, '数字字符串窗口在降级态必须可用'
        assert rows[0]['cpu_usage'] == 37

    def test_sql_error_does_not_mark_global_degraded(self):
        """子表不存在等 SQL 类错误不得把健康的 TDengine 判成不可用。

        只有连接失败才应触发全局降级；否则查一个从未上报过数的新节点会让
        全系统写入改道主库 5 分钟。

        注意：SQL 错误会**回落读降级表**（与写入侧「非连接类失败也补写」
        对称，避免"降级表有数据、图表全空"），但不置 degraded 标志。
        """
        from src.apps.tdengine.exceptions import TDengineQueryError

        with patch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineQueryError('TDengine SQL error: table does not exist'),
        ):
            rows = _run(TDengineQuery.query_node_usage(NODE_UUID, WINDOW_START, WINDOW_END))

        # 降级表里有这条数据 → 回落读到它（不是空）。
        assert len(rows) == 1
        assert rows[0]['cpu_usage'] == 37
        assert degradation.current_mode().degraded is False, 'SQL 错误不应置全局降级'

    def test_sql_error_returns_empty_when_fallback_also_empty(self):
        """当 SQL 错误且降级表无数据时返回空（不报错、不置降级）。"""
        from src.apps.tdengine.exceptions import TDengineQueryError

        with patch(
            'src.apps.tdengine.query.tdengine_client.aquery',
            side_effect=TDengineQueryError('TDengine SQL error: syntax error'),
        ):
            rows = _run(TDengineQuery.query_node_usage(OTHER_UUID, WINDOW_START, WINDOW_END))

        assert rows == []
        assert degradation.current_mode().degraded is False

    def test_subtable_ddl_failure_falls_back(self):
        """子表 DDL 失败（冷启动 + TDengine 不可达）必须仍能降级。

        子表缓存为空时第一条写入必经 DDL；若 ensure 在降级包装外，
        TDengine 不可达会直接抛 TDengineSchemaError，永远走不到补写主库。
        """
        from src.apps.tdengine.exceptions import TDengineConnectionError as ConnErr

        TelemetryNodeUsage.objects.all().delete()
        _clear_degraded_key()

        async def _ddl_boom(*args, **kwargs):
            """DDL 失败路径：模拟连接拒绝。"""
            raise ConnErr('Connection refused')

        with patch('src.apps.tdengine.query.ensure_node_subtables', side_effect=_ddl_boom), \
             patch('src.apps.tdengine.query.tdengine_client.ainsert') as ainsert:
            ok = _run(TDengineQuery.write_node_usage(
                node_uuid=NODE_UUID,
                cpu_usage=88,
                memory_used=1024,
                swap_used=0,
                disk_io_read=10,
                disk_io_write=20,
                loadavg_1m=0.5,
                loadavg_5m=0.4,
                loadavg_15m=0.3,
            ))

        assert ok is True, 'DDL 失败必须降级补写而不是抛错'
        ainsert.assert_not_called()
        assert TelemetryNodeUsage.objects.filter(node_uuid=NODE_UUID).exists()
        _clear_degraded_key()


@pytest.mark.django_db
@override_settings(TDENGINE={
    'URL': 'http://127.0.0.1:1', 'USER': 'root', 'PASSWORD': 'x',
    'DATABASE': 'sm', 'KEEP_DAYS': 180,
})
class TestMultiNodeQueryFacade(TransactionTestCase):
    """多节点门面接口（大屏趋势用）的三态分流。

    ``override_settings`` 钉住"TDengine 已配置"：本机 ``data/config.json``
    与干净检出的默认配置不同，不钉住会让 TDengine 路径的用例在干净环境
    下走降级分支而失败。
    """

    def setUp(self):
        """清空遥测降级表与降级状态键。"""
        TelemetryNodeUsage.objects.all().delete()
        TelemetryNetworkUsage.objects.all().delete()
        _clear_degraded_key()

    def tearDown(self):
        """清理降级表与降级状态键，并调用父类 tearDown。"""
        TelemetryNodeUsage.objects.all().delete()
        TelemetryNetworkUsage.objects.all().delete()
        _clear_degraded_key()
        super().tearDown()

    def test_unconfigured_mode_reads_fallback(self):
        """未配置 TDengine（use_fallback）时直接读降级表，不打 TDengine。"""
        TelemetryNodeUsage.objects.create(
            node_uuid=NODE_UUID, ts=TS_MS, cpu_usage=11, memory_used=1,
            swap_used=0, disk_io_read=0, disk_io_write=0,
            loadavg_1m=0.0, loadavg_5m=0.0, loadavg_15m=0.0,
        )
        degradation.mark_degraded('未配置')
        try:
            with patch('src.apps.tdengine.query.tdengine_client.aquery') as aquery:
                rows = _run(TDengineQuery.query_node_usage_multi(
                    [NODE_UUID], WINDOW_START, WINDOW_END,
                ))
            aquery.assert_not_called()
        finally:
            _clear_degraded_key()

        assert len(rows) == 1
        assert rows[0]['cpu_usage'] == 11

    def test_hyphenated_uuid_is_preserved_in_fallback_rows(self):
        """降级行里的 node_uuid 保留连字符形态，前端按原 UUID 匹配才有效。"""
        TelemetryNodeUsage.objects.create(
            node_uuid=NODE_UUID, ts=TS_MS, cpu_usage=11, memory_used=1,
            swap_used=0, disk_io_read=0, disk_io_write=0,
            loadavg_1m=0.0, loadavg_5m=0.0, loadavg_15m=0.0,
        )
        degradation.mark_degraded('测试')
        try:
            rows = _run(TDengineQuery.query_node_usage_multi(
                [NODE_UUID], WINDOW_START, WINDOW_END,
            ))
        finally:
            _clear_degraded_key()

        assert rows[0]['node_uuid'] == NODE_UUID

    def test_tdengine_path_uses_raw_uuid_as_tag_filter(self):
        """走 TDengine 路径时 TAG 过滤必须用带连字符的原始 UUID。

        子表名里的下划线形态只用于表名，TAG ``node_uuid`` 存的是原始
        UUID；用下划线形态做 WHERE 过滤会恒查不到数据。
        """
        captured = {}

        async def fake_aquery(sql):
            """伪查询：捕获 SQL 并返回空行。"""
            captured['sql'] = sql
            return []

        with patch('src.apps.tdengine.query.tdengine_client.aquery', fake_aquery):
            _run(TDengineQuery.query_node_usage_multi([NODE_UUID], WINDOW_START, WINDOW_END))

        sql = captured['sql']
        assert f"'{NODE_UUID}'" in sql
        assert f"'{NODE_UUID.replace('-', '_')}'" not in sql

    def test_empty_node_list_short_circuits(self):
        """空节点列表不触发任何查询。"""
        with patch('src.apps.tdengine.query.tdengine_client.aquery') as aquery:
            assert _run(TDengineQuery.query_node_usage_multi([], 1, 2)) == []
        aquery.assert_not_called()

    def test_illegal_uuid_raises_value_error(self):
        """非法 UUID 是调用方契约错误，必须上抛而不是降级成空。"""
        with pytest.raises(ValueError):
            _run(TDengineQuery.query_node_usage_multi(['not-a-uuid'], 1, 2))


@pytest.mark.django_db
@override_settings(TDENGINE={
    'URL': 'http://127.0.0.1:1', 'USER': 'root', 'PASSWORD': 'x',
    'DATABASE': 'sm', 'KEEP_DAYS': 180,
})
class TestWriteMethodsFallBackOnConnectionError(TransactionTestCase):
    """单条写方法在连接异常时补写降级表，不丢数据。

    ``override_settings`` 钉住"TDengine 已配置"，理由同 MultiNode 类。
    """

    def setUp(self):
        """清空节点使用率降级表与降级状态键。"""
        TelemetryNodeUsage.objects.all().delete()
        _clear_degraded_key()

    def tearDown(self):
        """清理降级表与降级状态键，并调用父类 tearDown。"""
        TelemetryNodeUsage.objects.all().delete()
        _clear_degraded_key()
        super().tearDown()

    def test_write_node_usage_persists_to_fallback_on_connection_error(self):
        """节点使用率写入异常 → 降级表落行。"""
        timestamp = datetime.fromtimestamp(TS_MS / 1000, tz=datetime_timezone.utc)
        with patch(
            'src.apps.tdengine.query.tdengine_client.ainsert',
            side_effect=TDengineConnectionError('down'),
        ), patch(
            'src.apps.tdengine.query.ensure_node_subtables',
            new=_async_noop,
        ):
            ok = _run(TDengineQuery.write_node_usage(
                node_uuid=NODE_UUID,
                cpu_usage=42,
                memory_used=1024,
                swap_used=0,
                disk_io_read=100,
                disk_io_write=200,
                loadavg_1m=0.5,
                loadavg_5m=0.4,
                loadavg_15m=0.3,
                timestamp=timestamp,
            ))

        assert ok is True
        row = TelemetryNodeUsage.objects.get(node_uuid=NODE_UUID)
        assert row.cpu_usage == 42
        assert row.ts == TS_MS
        assert degradation.current_mode().degraded is True

    def test_write_node_usage_without_fallback_propagates_error(self):
        """关闭回退（allow_fallback=False，回迁重放）遇到连接异常必须上抛。

        回迁期间若把失败静默写成降级表，随后"written == read"会删掉原行，
        导致数据既不在 TDengine 也不在主库。
        """
        with patch(
            'src.apps.tdengine.query.tdengine_client.ainsert',
            side_effect=TDengineConnectionError('down'),
        ), patch(
            'src.apps.tdengine.query.ensure_node_subtables',
            new=_async_noop,
        ):
            with pytest.raises(TDengineConnectionError):
                _run(TDengineQuery.write_node_usage(
                    node_uuid=NODE_UUID,
                    cpu_usage=42,
                    memory_used=1024,
                    swap_used=0,
                    disk_io_read=100,
                    disk_io_write=200,
                    loadavg_1m=0.5,
                    loadavg_5m=0.4,
                    loadavg_15m=0.3,
                    allow_fallback=False,
                ))

        assert TelemetryNodeUsage.objects.count() == 0


async def _async_noop(*args, **kwargs):
    """异步空实现，用于替换子表创建。"""
    return None


class TestClientTimeoutClassification(SimpleTestCase):
    """客户端层异常归类：超时必须算连接失败，不能被吞成软失败。

    这是「写数据静默丢失」P0 的直接回归锁。aiohttp 的 ClientTimeout 抛
    asyncio.TimeoutError，其 MRO 为 TimeoutError→OSError→Exception；
    修复前它落到 aexecute 的 except Exception 被包装成 TDengineQueryError，
    再被 ainsert 吞成 False——既不降级也不告警。
    """

    def _client(self):
        """构造一个已初始化、URL 非空的 client 实例（不连网）。"""
        from src.apps.tdengine.client import TDengineClient

        client = TDengineClient()
        client._config = {'url': 'http://127.0.0.1:1', 'database': 'sm',
                          'user': 'root', 'password': 'x'}
        client._initialized = True
        return client

    def test_timeout_is_wrapped_as_connection_error(self):
        """执行方法 aexecute 收到超时必须抛 TDengineConnectionError。"""
        from unittest.mock import patch

        client = self._client()

        async def _boom(sql, db=None):
            """执行哨兵：抛超时。"""
            raise TimeoutError('total timeout')

        with patch.object(client, '_raw_aexecute', _boom):
            with pytest.raises(TDengineConnectionError):
                _run(client.aexecute('SELECT 1'))

    def test_ainsert_propagates_connection_error(self):
        """插入方法 ainsert 不得把连接类失败吞成 False（否则数据静默丢失）。"""
        from unittest.mock import patch

        client = self._client()

        async def _boom(sql, db=None):
            """执行哨兵：抛连接错误。"""
            raise TDengineConnectionError('Connection refused')

        with patch.object(client, '_raw_aexecute', _boom):
            with pytest.raises(TDengineConnectionError):
                _run(client.ainsert('INSERT INTO t VALUES (1)'))

    def test_ainsert_still_returns_false_for_sql_error(self):
        """纯 SQL 错误仍返回 False（既有语义不变）。"""
        from unittest.mock import patch

        from src.apps.tdengine.exceptions import TDengineQueryError

        client = self._client()

        async def _sql_err(sql, db=None):
            """执行哨兵：抛 SQL 错误。"""
            raise TDengineQueryError('TDengine SQL error: syntax error')

        with patch.object(client, '_raw_aexecute', _sql_err):
            assert _run(client.ainsert('INSERT bad')) is False

    def test_rest_code_11_is_connection_error(self):
        """当 REST 返回 code=11（Unable to establish connection）时必须算连接失败。

        taosd 挂掉而 taosadapter 存活时，REST 仍回 HTTP 200，只是响应体
        ``{"code":11,"desc":"Unable to establish connection"}``。修复前它被
        归为 TDengineQueryError → 被 ainsert 吞成 False → 不降级、不补写，
        遥测静默丢失。这是"已配置但不可达"最真实的形态。
        """
        from src.apps.tdengine.client import TDengineClient

        conn_body = {'code': 11, 'desc': 'Unable to establish connection'}
        with pytest.raises(TDengineConnectionError):
            TDengineClient._check_response_body(conn_body, 'INSERT INTO t VALUES (1)')

    def test_rest_sql_error_code_is_query_error(self):
        """普通非零 code（表不存在/语法错）仍是 TDengineQueryError。"""
        from src.apps.tdengine.client import TDengineClient
        from src.apps.tdengine.exceptions import TDengineQueryError

        with pytest.raises(TDengineQueryError):
            TDengineClient._check_response_body(
                {'code': 9826, 'desc': 'Table does not exist'}, 'SELECT 1',
            )

    def test_initialized_flag_not_set_when_schema_init_fails(self):
        """建超表失败时不得把 _initialized 置位。

        提前置位会让本进程后续所有调用跳过重试，导致 TDengine 恢复后
        遥测仍永久静默丢失。
        """
        from unittest.mock import patch

        client = self._client()
        client._initialized = False
        calls = {'n': 0}

        async def _fail_stables(*, client):
            """建超表失败哨兵：计数并抛连接错误。"""
            calls['n'] += 1
            raise TDengineConnectionError('down')

        async def _ok_db():
            """建库成功哨兵：空实现。"""
            return None

        with patch.object(client, 'ensure_database', _ok_db), \
             patch('src.apps.tdengine.schema.ensure_stables', _fail_stables):
            with pytest.raises(TDengineConnectionError):
                _run(client.ensure_initialized())

        assert client._initialized is False, '_initialized 不得在 schema 成功前置位'
        # 再调一次必须重试（证明没有被"已初始化"短路）。
        with patch.object(client, 'ensure_database', _ok_db), \
             patch('src.apps.tdengine.schema.ensure_stables', _fail_stables):
            with pytest.raises(TDengineConnectionError):
                _run(client.ensure_initialized())
        assert calls['n'] == 2, '契约：失败后下一次调用必须重新尝试初始化'

    def test_concurrent_init_waits_instead_of_deadlocking(self):
        """并发初始化必须全部成功，且不能在半初始化状态下放行。

        用 Event 协调时有两个坑：① 后到者若直接 return，会在超表还没建好
        时执行 SQL；② 初始化流程内部的重入（ensure_stables → aexecute →
        ensure_initialized）若也 await 同一个 event，会等自己而死锁。
        本条锁住"全部成功 + 不死锁"。
        """
        from unittest.mock import patch

        client = self._client()
        client._initialized = False
        seen = {'ensure_stables_calls': 0}

        async def _ok_db():
            """建库成功哨兵：空实现。"""
            return None

        async def _slow_stables(*, client):
            """慢建超表哨兵：计数、延时并模拟重入初始化。"""
            seen['ensure_stables_calls'] += 1
            await asyncio.sleep(0.02)
            # 模拟 ensure_stables 内部走 aexecute → ensure_initialized 的重入
            await client.ensure_initialized()

        async def _gather():
            """并发聚合：同时发起 6 个初始化。"""
            async def one():
                """单个初始化任务：限时等待完成。"""
                await asyncio.wait_for(client.ensure_initialized(), timeout=5)
            await asyncio.gather(*[one() for _ in range(6)])

        with patch.object(client, 'ensure_database', _ok_db), \
             patch('src.apps.tdengine.schema.ensure_stables', _slow_stables):
            _run(_gather())

        assert client._initialized is True
        assert seen['ensure_stables_calls'] == 1, '并发只应真正初始化一次'

    def test_concurrent_initialization_across_event_loops(self):
        """不同线程中的事件循环可共享同一次初始化。"""
        client = self._client()
        client._initialized = False
        started, ready = Event(), Event()
        executions = []

        async def prepare():
            """首个初始化：记录建库、置起始信号并等待放行。"""
            executions.append('database')
            started.set()
            assert await asyncio.to_thread(ready.wait, 5)

        async def join():
            """后到初始化：放行首个初始化后加入等待。"""
            ready.set()
            await asyncio.wait_for(client.ensure_initialized(), timeout=5)

        with patch.object(client, 'ensure_database', prepare), patch('src.apps.tdengine.schema.ensure_stables'), ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(lambda: _run(client.ensure_initialized()))
            assert started.wait(5)
            second = pool.submit(lambda: _run(join()))
            first.result(timeout=5)
            second.result(timeout=5)
        assert executions == ['database']

