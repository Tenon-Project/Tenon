"""TelemetryPort 单元测试。

验证：
- allowlist 命中的查询返回 TelemetryRow 元组。
- SQL 拼装使用参数化转义（不出现原始未转义字符串字面值）。
- 聚合 + 时间分桶生成 INTERVAL 子句。
- own_plugin scope 自动注入 plugin_id 过滤。
- all_nodes scope 不注入额外过滤。
- frozen DTO 拒绝非法 op / 空字段 / 错误类型。
"""
from __future__ import annotations

from datetime import datetime
from zoneinfo import ZoneInfo

import pytest
from django.test import override_settings

from src.apps.plugin.core.port_adapters import TelemetryPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.telemetry import (
    TelemetryAccessDenied,
    TelemetryAccessSpec,
    TelemetryAggregation,
    TelemetryFilter,
    TelemetryRow,
    TelemetryTimeRange,
    TelemetryMetricSample,
    TelemetryWriteSpec,
    VALID_FILTER_OPS,
    VALID_SCOPES,
)


class _FakeTDengineClient:
    """假 TDengine 客户端：记录执行的 SQL 并返回预置结果行。"""

    def __init__(self, rows=None):
        """初始化预置结果行与已执行 SQL 记录。"""
        self.rows = list(rows or [])
        self.executed_sql: list[str] = []

    def query(self, sql: str):
        """记录执行的 SQL 并返回预置结果行。"""
        self.executed_sql.append(sql)
        return list(self.rows)


class _FakeMetricWriter:
    """假指标写入器：记录通用指标写入请求。"""

    def __init__(self) -> None:
        """初始化写入记录列表。"""
        self.records: list[dict[str, object]] = []

    def insert_plugin_metrics(self, records: list[dict[str, object]]) -> int:
        """记录通用指标写入请求。"""
        self.records.extend(records)
        return len(records)


def _allowlist(*specs):
    """构造返回固定遥测 allowlist 的 manifest 查询函数。"""
    return lambda plugin_id: tuple(specs)


@pytest.fixture
def fake_client():
    """提供含两条预置节点用量样本的假 TDengine 客户端。"""
    return _FakeTDengineClient(rows=[
        {'ts': 1_700_000_000_000, 'node_uuid': 'node-a', 'usage': 42.5},
        {'ts': 1_700_000_060_000, 'node_uuid': 'node-a', 'usage': 47.0},
    ])


@pytest.fixture
def adapter_factory(fake_client):
    """提供构造 TelemetryPortAdapter 的工厂，并在用毕重置单例。"""

    def _factory(allowlist_specs, project_access_check=None):
        """按指定 allowlist 与项目访问检查函数构造适配器。"""
        TelemetryPortAdapter.reset()
        return TelemetryPortAdapter(
            client=fake_client,
            manifest_lookup=_allowlist(*allowlist_specs),
            project_access_check=project_access_check or (lambda actor, project_id: True),
        )
    yield _factory
    TelemetryPortAdapter.reset()


@pytest.fixture
def actor():
    """提供普通用户的 actor 上下文。"""
    return ActorContext(user_id=42, is_superuser=False)


@pytest.fixture
def super_actor():
    """提供超级管理员的 actor 上下文。"""
    return ActorContext(user_id=1, is_superuser=True)


_ENABLED_TDENGINE_SETTINGS = {
    'URL': 'http://tdengine.example.test:6041',
    'USER': 'root',
    'PASSWORD': 'x',
    'DATABASE': 'sm',
    'KEEP_DAYS': 180,
}


@pytest.fixture
def _enable_tdengine():
    """在测试作用域内覆盖设置以启用 TDengine 配置。"""
    with override_settings(TDENGINE=_ENABLED_TDENGINE_SETTINGS):
        yield


@pytest.mark.usefixtures('_enable_tdengine')
class TestTelemetryPortQueryBasics:
    """TelemetryPort 基础查询测试：时间戳换算、SQL 拼装与聚合分桶。"""

    @override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
    def test_naive_iso_timestamp_uses_project_default_timezone(self) -> None:
        """无时区 ISO 时间戳按项目默认时区换算为毫秒。"""
        expected = int(datetime(2025, 7, 14, 9, 30, tzinfo=ZoneInfo('Asia/Shanghai')).timestamp() * 1000)

        assert TelemetryPortAdapter._timestamp_to_milliseconds('2025-07-14T09:30:00') == expected
        assert TelemetryPortAdapter._timestamp_to_milliseconds('2025-07-14T01:30:00Z') == expected

    def test_default_adapter_uses_low_level_tdengine_client(
        self,
        monkeypatch: pytest.MonkeyPatch,
        actor: ActorContext,
    ) -> None:
        """默认适配器必须绑定真正提供同步 query() 的 TDengine 客户端。"""
        from src.apps.plugin.core import port_adapters
        from src.apps.tdengine import client as tdengine_client_module

        fake_client = _FakeTDengineClient(rows=[
            {'ts': '2023-11-14T22:13:20.000Z', 'node_uuid': 'node-a', 'usage': 42.5},
        ])
        monkeypatch.setattr(tdengine_client_module, 'tdengine_client', fake_client)
        monkeypatch.setattr(
            port_adapters,
            '_manifest_telemetry_access',
            lambda plugin_id: (
                TelemetryAccessSpec(
                    super_table='st_node_accelerator',
                    scope='all_nodes',
                ),
            ),
        )
        TelemetryPortAdapter.reset()

        rows = TelemetryPortAdapter.default().query(
            plugin_id='sample-runner',
            actor_context=actor,
            super_table='st_node_accelerator',
            filters=(TelemetryFilter(field='node_uuid', op='eq', value='node-a'),),
            time_range=TelemetryTimeRange(start_ts=1_700_000_000, end_ts=1_700_000_300),
        )

        assert len(rows) == 1
        assert rows[0].ts == 1_700_000_000_000
        assert len(fake_client.executed_sql) == 1

    def test_default_adapter_uses_separate_metric_writer(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """默认查询客户端与高频指标写入器必须使用各自真实契约。"""
        from src.apps.plugin.core import port_adapters
        from src.apps.tdengine import query as tdengine_query_module

        fake_writer = _FakeMetricWriter()
        monkeypatch.setattr(tdengine_query_module, 'TDengineQuery', fake_writer)
        monkeypatch.setattr(
            port_adapters,
            '_manifest_telemetry_write',
            lambda plugin_id: (TelemetryWriteSpec(stream='metrics'),),
        )
        TelemetryPortAdapter.reset()

        written = TelemetryPortAdapter.default().write_metrics(
            plugin_id='sample-runner',
            project_id='project-1',
            stream='metrics',
            samples=(TelemetryMetricSample(
                entity_id='run-1',
                metric_name='loss',
                sequence=1,
                numeric_value=0.5,
                source='sdk',
                partition=0,
            ),),
        )

        assert written == 1
        assert fake_writer.records[0]['entity_id'] == 'run-1'

    def test_query_returns_rows_for_allowlisted_super_table(self, adapter_factory, actor, fake_client):
        """allowlist 命中的超级表查询返回 TelemetryRow 元组。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_accelerator', scope='all_nodes'),
        ])

        rows = adapter.query(
            plugin_id='sample-runner',
            actor_context=actor,
            super_table='st_node_accelerator',
            filters=(TelemetryFilter(field='node_uuid', op='eq', value='node-a'),),
            time_range=TelemetryTimeRange(start_ts=1_700_000_000, end_ts=1_700_000_300),
        )

        assert len(rows) == 2
        assert all(isinstance(row, TelemetryRow) for row in rows)
        assert rows[0].ts == 1_700_000_000_000
        tag_map = dict(rows[0].tags)
        assert tag_map['node_uuid'] == 'node-a'
        value_map = dict(rows[0].values)
        assert value_map['usage'] == 42.5
        assert len(fake_client.executed_sql) == 1
        assert fake_client.executed_sql[0].startswith('SELECT *, TBNAME AS storage_table FROM st_node_accelerator WHERE ')

    def test_query_with_filter_uses_parameterized_sql(self, adapter_factory, actor, fake_client):
        """过滤条件拼装为参数化 SQL：字符串加引号、数值直接注入。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])

        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(
                TelemetryFilter(field='node_uuid', op='eq', value="node-x"),
                TelemetryFilter(field='cpu_usage', op='ge', value=50),
            ),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=100),
        )

        sql = fake_client.executed_sql[0]
        # 字符串值用引号包裹（参数化）；数值直接注入；保留单引号边界
        assert "node_uuid = 'node-x'" in sql
        assert "cpu_usage >= 50" in sql
        # ts 范围已转换为毫秒
        assert "ts >= 0" in sql
        assert "ts <= 100000" in sql

    def test_aggregation_returns_bucketed_data(self, adapter_factory, actor, fake_client):
        """聚合 + 时间分桶生成 INTERVAL 子句且位于 WHERE 之后。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])

        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(),
            time_range=TelemetryTimeRange(start_ts=1_700_000_000, end_ts=1_700_000_600),
            aggregation=TelemetryAggregation(function='avg', bucket_seconds=60),
        )

        sql = fake_client.executed_sql[0]
        assert "AVG(*)" in sql
        assert "INTERVAL(60s)" in sql
        assert sql.endswith("ORDER BY ts ASC")
        # INTERVAL 必须在 WHERE 之后
        where_idx = sql.index("WHERE")
        interval_idx = sql.index("INTERVAL(")
        assert where_idx < interval_idx

    def test_aggregation_without_bucket_does_not_emit_interval(self, adapter_factory, actor, fake_client):
        """无分桶的聚合不生成 INTERVAL 子句。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])

        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=100),
            aggregation=TelemetryAggregation(function='max'),
        )
        sql = fake_client.executed_sql[0]
        assert "MAX(*)" in sql
        assert "INTERVAL" not in sql

    def test_in_op_emits_comma_separated_quoted_values(self, adapter_factory, actor, fake_client):
        """in 操作符生成逗号分隔的带引号值列表。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])
        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(TelemetryFilter(field='node_uuid', op='in', value=['a', 'b', 'c']),),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )
        sql = fake_client.executed_sql[0]
        assert "node_uuid IN ('a', 'b', 'c')" in sql

    def test_between_op_emits_range_predicate(self, adapter_factory, actor, fake_client):
        """between 操作符生成 >= 与 <= 的范围谓词。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])
        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(TelemetryFilter(field='cpu_usage', op='between', value=(10, 90)),),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )
        sql = fake_client.executed_sql[0]
        assert "cpu_usage >= 10" in sql
        assert "cpu_usage <= 90" in sql

    @override_settings(TDENGINE={'URL': 'http://tdengine.example.test:6041', 'USER': 'root', 'PASSWORD': 'x', 'DATABASE': 'sm', 'KEEP_DAYS': 180})
    def test_reserved_filter_field_is_quoted(self, adapter_factory, actor, fake_client):
        """过滤字段必须作为 TDengine 标识符引用，兼容 partition 等保留字。

        显式配置 TDengine：默认（未配置）下 st_plugin_metric 会分流到主库
        降级读取，本用例要验证的是 TDengine 直查的标识符转义。
        """
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_plugin_metric', scope='own_plugin'),
        ])

        adapter.query(
            plugin_id='sample-plugin',
            actor_context=actor,
            super_table='st_plugin_metric',
            filters=(
                TelemetryFilter(field='partition', op='eq', value=2),
                TelemetryFilter(field='stream', op='eq', value='metrics'),
            ),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )

        assert '`partition` = 2' in fake_client.executed_sql[0]
        assert "`stream` = 'metrics'" in fake_client.executed_sql[0]


@pytest.mark.usefixtures('_enable_tdengine')
class TestTelemetryPortScope:
    """TelemetryPort 作用域测试：own_plugin 注入过滤、all_nodes 不注入。"""

    def test_own_plugin_scope_injects_plugin_id_filter(self, adapter_factory, actor, fake_client):
        """own_plugin 作用域自动注入 plugin_id 过滤条件。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='own_plugin'),
        ])

        adapter.query(
            plugin_id='sample-runner',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )

        sql = fake_client.executed_sql[0]
        assert "plugin_id = 'sample-runner'" in sql

    def test_own_plugin_scope_accepts_matching_explicit_plugin_id(self, adapter_factory, actor):
        """own_plugin 作用域下显式传入匹配的 plugin_id 不报错。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='own_plugin'),
        ])

        adapter.query(
            plugin_id='sample-runner',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(TelemetryFilter(field='plugin_id', op='eq', value='sample-runner'),),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )

    def test_all_nodes_scope_adds_no_extra_filter(self, adapter_factory, actor, fake_client):
        """all_nodes 作用域不注入额外的 plugin_id/project_id 过滤。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])

        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )

        sql = fake_client.executed_sql[0]
        assert 'plugin_id' not in sql
        assert 'project_id' not in sql


class TestTelemetryDTO:
    """遥测 DTO 契约测试：冻结与非法 op/字段/类型拒绝。"""

    def test_filter_frozen(self):
        """TelemetryFilter 冻结，构造后不可修改字段。"""
        f = TelemetryFilter(field='node_uuid', op='eq', value='x')
        with pytest.raises(Exception):
            f.field = 'other'

    def test_filter_unknown_op_rejected(self):
        """未知的过滤操作符被拒绝。"""
        with pytest.raises(ValueError):
            TelemetryFilter(field='node_uuid', op='regex', value='x')  # type: ignore[arg-type]

    def test_filter_empty_field_rejected(self):
        """空过滤字段名被拒绝。"""
        with pytest.raises(ValueError):
            TelemetryFilter(field='', op='eq', value='x')

    def test_filter_in_requires_list(self):
        """in 操作符要求值为列表。"""
        with pytest.raises(ValueError):
            TelemetryFilter(field='f', op='in', value='not-a-list')

    def test_filter_between_requires_two_elements(self):
        """between 操作符要求恰好两个元素。"""
        with pytest.raises(ValueError):
            TelemetryFilter(field='f', op='between', value=(1,))
        with pytest.raises(ValueError):
            TelemetryFilter(field='f', op='between', value=(1, 2, 3))

    def test_time_range_validates_order(self):
        """时间范围校验起止顺序与非负时间戳。"""
        with pytest.raises(ValueError):
            TelemetryTimeRange(start_ts=100, end_ts=50)
        with pytest.raises(ValueError):
            TelemetryTimeRange(start_ts=-1, end_ts=10)

    def test_aggregation_invalid_function_rejected(self):
        """非法聚合函数被拒绝。"""
        with pytest.raises(ValueError):
            TelemetryAggregation(function='median')  # type: ignore[arg-type]

    def test_aggregation_invalid_bucket_rejected(self):
        """分桶秒数为零或负数被拒绝。"""
        with pytest.raises(ValueError):
            TelemetryAggregation(function='avg', bucket_seconds=0)
        with pytest.raises(ValueError):
            TelemetryAggregation(function='avg', bucket_seconds=-5)

    def test_access_spec_invalid_scope_rejected(self):
        """非法访问作用域被拒绝。"""
        with pytest.raises(ValueError):
            TelemetryAccessSpec(super_table='st_node_usage', scope='cross_tenant')  # type: ignore[arg-type]

    def test_row_frozen(self):
        """TelemetryRow 冻结，构造后不可修改字段。"""
        row = TelemetryRow(ts=1, tags=(), values=())
        with pytest.raises(Exception):
            row.ts = 99


class TestConstants:
    """遥测端口常量契约测试。"""

    def test_valid_filter_ops(self):
        """有效过滤操作符集合与契约一致。"""
        assert VALID_FILTER_OPS == frozenset({'eq', 'in', 'ge', 'le', 'between'})

    def test_valid_scopes(self):
        """有效作用域集合与契约一致。"""
        assert VALID_SCOPES == frozenset({'own_plugin', 'all_nodes', 'project_scoped'})


class TestManifestTelemetryAccessValidation:
    """manifest 校验 — telemetry_access 字段。"""

    def _base_manifest(self, *, telemetry_access, with_permission=True):
        """构造带 telemetry_access 声明的基础 manifest。"""
        from src.apps.plugin.tests import perm_decl
        manifest = {
            'id': 'tel-plugin',
            'name': 'Telemetry Plugin',
            'version': '1.0.0',
            'api_version': 2,
            'sdk_version': '^3.0',
            'permissions': [],
            'telemetry_access': telemetry_access,
        }
        if with_permission:
            manifest['permissions'].append(perm_decl('plugin.telemetry.read'))
        return manifest

    def test_known_super_table_accepted(self):
        """已知超级表通过 manifest 校验。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(telemetry_access=[
            {'super_table': 'st_node_accelerator', 'scope': 'all_nodes'},
            {'super_table': 'st_node_usage', 'scope': 'project_scoped'},
        ])
        loader._validate_manifest(manifest)
        assert manifest['telemetry_access'][0]['super_table'] == 'st_node_accelerator'

    def test_unknown_super_table_rejected(self):
        """未知超级表被 manifest 校验拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(telemetry_access=[
            {'super_table': 'st_attacker_secrets', 'scope': 'all_nodes'},
        ])
        with pytest.raises(ValueError, match='super_table'):
            loader._validate_manifest(manifest)

    def test_unknown_scope_rejected(self):
        """未知作用域被 manifest 校验拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(telemetry_access=[
            {'super_table': 'st_node_usage', 'scope': 'cross_tenant'},
        ])
        with pytest.raises(ValueError, match='scope'):
            loader._validate_manifest(manifest)

    def test_unknown_top_level_field_rejected(self):
        """telemetry_access 内的未知顶层字段被拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(telemetry_access=[
            {'super_table': 'st_node_usage', 'scope': 'all_nodes', 'rogue': 'x'},
        ])
        with pytest.raises(ValueError, match='未知字段'):
            loader._validate_manifest(manifest)

    def test_missing_permission_rejected(self):
        """缺少 plugin.telemetry.read 权限被拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(
            telemetry_access=[{'super_table': 'st_node_usage', 'scope': 'all_nodes'}],
            with_permission=False,
        )
        with pytest.raises(ValueError, match='plugin.telemetry.read'):
            loader._validate_manifest(manifest)

    def test_duplicate_super_table_rejected(self):
        """重复的超级表声明被拒绝。"""
        from src.apps.plugin.core.loader import PluginLoader
        loader = PluginLoader()
        manifest = self._base_manifest(telemetry_access=[
            {'super_table': 'st_node_usage', 'scope': 'all_nodes'},
            {'super_table': 'st_node_usage', 'scope': 'own_plugin'},
        ])
        with pytest.raises(ValueError, match='重复'):
            loader._validate_manifest(manifest)


@pytest.mark.django_db
class TestTelemetryPortPluginMetricFallback:
    """st_plugin_metric 在 TDengine 未配置/降级时读主库降级表。"""

    @pytest.fixture(autouse=True)
    def _unconfigured_tdengine(self, monkeypatch):
        """移除 TDENGINE_URL 环境变量，强制走未配置降级路径。"""
        # The explicit environment URL takes precedence over Django settings.
        # A full suite can run against real TDengine; these particular tests
        # intentionally exercise the no-configuration fallback contract.
        monkeypatch.delenv("TDENGINE_URL", raising=False)


    @override_settings(TDENGINE={'URL': '', 'USER': 'root', 'PASSWORD': 'x', 'DATABASE': 'sm', 'KEEP_DAYS': 180})
    def test_plugin_metric_query_reads_fallback_table(self, adapter_factory, actor, fake_client):
        """未配置 TDengine：st_plugin_metric 查询走主库降级表（毫秒 int 传参）。"""
        from src.apps.tdengine.fallback import write_plugin_metric

        write_plugin_metric(
            plugin_id='sample-plugin', project_id='p1', stream='metrics', entity_id='e1',
            metric_name='loss', sequence=1, numeric_value=0.5, source='worker', partition=0,
            timestamp_ms=1_700_000_000_000,
        )
        # e2 在查询时间范围之外（1_700_000_100 秒之后），应被过滤。
        write_plugin_metric(
            plugin_id='sample-plugin', project_id='p1', stream='metrics', entity_id='e2',
            metric_name='loss', sequence=1, numeric_value=0.7, source='worker', partition=0,
            timestamp_ms=1_700_000_500_000,
        )
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_plugin_metric', scope='own_plugin'),
        ])

        rows = adapter.query(
            plugin_id='sample-plugin',
            actor_context=actor,
            super_table='st_plugin_metric',
            filters=(TelemetryFilter(field='stream', op='eq', value='metrics'),),
            time_range=TelemetryTimeRange(start_ts=1_699_999_000, end_ts=1_700_000_100),
        )

        # 仅 e1（时间范围内）返回，且不触达 TDengine 客户端。
        # entity_id 等归属字段归入 tags（TELEMETRY_TAG_FIELDS）。
        entity_ids = [dict(row.tags)['entity_id'] for row in rows]
        assert entity_ids == ['e1']
        assert fake_client.executed_sql == []

    @override_settings(TDENGINE={'URL': '', 'USER': 'root', 'PASSWORD': 'x', 'DATABASE': 'sm', 'KEEP_DAYS': 180})
    def test_plugin_metric_aggregation_rejected_in_fallback(self, adapter_factory, actor):
        """降级态聚合查询明确报错（主库无 INTERVAL 等价物）。"""
        from src.apps.tdengine.fallback import write_plugin_metric

        write_plugin_metric(
            plugin_id='sample-plugin', project_id='p1', stream='metrics', entity_id='e1',
            metric_name='loss', sequence=1, numeric_value=0.5, source='worker', partition=0,
            timestamp_ms=1_700_000_000_000,
        )
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_plugin_metric', scope='own_plugin'),
        ])

        with pytest.raises(RuntimeError, match='聚合'):
            adapter.query(
                plugin_id='sample-plugin',
                actor_context=actor,
                super_table='st_plugin_metric',
                filters=(),
                time_range=TelemetryTimeRange(start_ts=1_699_999_000, end_ts=1_700_000_100),
                aggregation=TelemetryAggregation(function='avg', bucket_seconds=60),
            )

    @override_settings(TDENGINE={'URL': '', 'USER': 'root', 'PASSWORD': 'x', 'DATABASE': 'sm', 'KEEP_DAYS': 180})
    def test_plugin_metric_non_eq_filter_rejected_in_fallback(self, adapter_factory, actor):
        """降级态比较过滤（ge/le/between）明确报错；等值与集合过滤是支持的。"""
        adapter = adapter_factory([
            TelemetryAccessSpec(super_table='st_plugin_metric', scope='own_plugin'),
        ])

        with pytest.raises(RuntimeError, match='等值/集合过滤'):
            adapter.query(
                plugin_id='sample-plugin',
                actor_context=actor,
                super_table='st_plugin_metric',
                filters=(TelemetryFilter(field='sequence', op='ge', value=1),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=10),
            )


@pytest.mark.django_db
class TestTelemetryPortReadSelfHealing:
    """TDengine「已配置但不可达」时插件遥测读必须自愈改读降级表。

    降级状态键只有在写入路径失败过之后才会被置位；如果只有读操作（例如
    插件只是在画图），``use_fallback`` 一直是 False，旧实现直接抛连接
    异常，下游普遍 ``except: return []``，插件图表在时序库故障期恒空。
    """

    @override_settings(TDENGINE={'URL': 'http://127.0.0.1:1', 'USER': 'root',
                                'PASSWORD': 'x', 'DATABASE': 'sm', 'KEEP_DAYS': 180})
    def test_query_self_heals_to_fallback_on_client_error(self, adapter_factory, actor):
        """客户端抛连接异常 → 标记降级 + 改读降级表返回数据。"""
        from src.apps.tdengine import degradation
        from src.apps.tdengine.fallback import write_plugin_metric
        from src.apps.tdengine.models import TelemetryPluginMetric
        from src.util.cache_keys import CACHE_KEY_TDENGINE_DEGRADED
        from django.core.cache import cache

        TelemetryPluginMetric.objects.all().delete()
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
        write_plugin_metric(
            plugin_id='sample-plugin', project_id='p1', stream='metrics', entity_id='e1',
            metric_name='loss', sequence=1, numeric_value=0.25, source='worker', partition=0,
            timestamp_ms=1_700_000_000_000,
        )

        class _ExplodingClient:
            """模拟 taosd 挂掉后 REST 端点连接被重置。"""

            def query(self, sql: str):
                """模拟连接重置异常。"""
                from src.apps.tdengine.client import TDengineConnectionError
                raise TDengineConnectionError('Connection reset by peer')

        TelemetryPortAdapter.reset()
        adapter = TelemetryPortAdapter(
            client=_ExplodingClient(),
            manifest_lookup=_allowlist(
                TelemetryAccessSpec(super_table='st_plugin_metric', scope='own_plugin'),
            ),
            project_access_check=lambda actor, project_id: True,
        )
        try:
            rows = adapter.query(
                plugin_id='sample-plugin',
                actor_context=actor,
                super_table='st_plugin_metric',
                filters=(
                    TelemetryFilter(field='stream', op='eq', value='metrics'),
                    TelemetryFilter(field='entity_id', op='eq', value='e1'),
                ),
                time_range=TelemetryTimeRange(start_ts=1_699_999_000, end_ts=1_700_000_100),
            )
        finally:
            TelemetryPortAdapter.reset()
            TelemetryPluginMetric.objects.all().delete()

        assert len(rows) == 1, '连接异常时必须自愈读降级表而不是返回空'
        assert rows[0].from_fallback is True
        values = dict(rows[0].values)
        assert values['numeric_value'] == pytest.approx(0.25)
        assert degradation.current_mode().degraded is True
        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

    @override_settings(TDENGINE={'URL': 'http://127.0.0.1:1', 'USER': 'root',
                                'PASSWORD': 'x', 'DATABASE': 'sm', 'KEEP_DAYS': 180})
    def test_self_heal_does_not_mask_unsupported_shape(self, adapter_factory, actor):
        """自愈改读降级表时，不支持的查询形态仍要按原语义报错。

        否则"TDengine 故障"会把"降级期不支持聚合"悄悄变成返回空数据，
        插件无法区分"没有数据"和"这个查询降级期不支持"。
        """
        from src.apps.tdengine import degradation
        from src.util.cache_keys import CACHE_KEY_TDENGINE_DEGRADED
        from django.core.cache import cache

        cache.delete(CACHE_KEY_TDENGINE_DEGRADED)

        class _ExplodingClient:
            """模拟连接被重置。"""

            def query(self, sql: str):
                """模拟连接重置异常。"""
                from src.apps.tdengine.client import TDengineConnectionError
                raise TDengineConnectionError('Connection reset by peer')

        TelemetryPortAdapter.reset()
        adapter = TelemetryPortAdapter(
            client=_ExplodingClient(),
            manifest_lookup=_allowlist(
                TelemetryAccessSpec(super_table='st_plugin_metric', scope='own_plugin'),
            ),
            project_access_check=lambda actor, project_id: True,
        )
        try:
            with pytest.raises(RuntimeError, match='聚合'):
                adapter.query(
                    plugin_id='sample-plugin',
                    actor_context=actor,
                    super_table='st_plugin_metric',
                    filters=(),
                    time_range=TelemetryTimeRange(start_ts=1_699_999_000, end_ts=1_700_000_100),
                    aggregation=TelemetryAggregation(function='avg', bucket_seconds=60),
                )
        finally:
            TelemetryPortAdapter.reset()
            cache.delete(CACHE_KEY_TDENGINE_DEGRADED)
