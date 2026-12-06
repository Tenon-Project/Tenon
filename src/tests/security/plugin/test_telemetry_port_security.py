"""TelemetryPort 安全测试。

每个测试都是安全边界：
- 未在 allowlist 中声明的超级表被拒。
- SQL 注入尝试被参数化转义，而非执行。
- project_scoped 必须携带 project_id 过滤，且 actor 必须有项目访问权。
- 跨项目越权被拒。
- 缺少 plugin.telemetry.read 权限被拒。
- 非法 op / 非法 scope / 非法 field 标识符被拒。
"""
from __future__ import annotations

import pytest

from src.apps.plugin.core.port_adapters import TelemetryPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.telemetry import (
    TelemetryAccessDenied,
    TelemetryAccessSpec,
    TelemetryAggregation,
    TelemetryFilter,
    TelemetryTimeRange,
)


class _FakeTDengineClient:
    def __init__(self):
        self.executed_sql: list[str] = []

    def query(self, sql: str):
        self.executed_sql.append(sql)
        return []


@pytest.fixture
def fake_client():
    return _FakeTDengineClient()


@pytest.fixture
def make_adapter(fake_client):
    def _build(allowlist, project_access_check=None):
        TelemetryPortAdapter.reset()
        return TelemetryPortAdapter(
            client=fake_client,
            manifest_lookup=lambda plugin_id: tuple(allowlist),
            project_access_check=project_access_check,
        )
    yield _build
    TelemetryPortAdapter.reset()


@pytest.fixture
def actor():
    return ActorContext(user_id=42, is_superuser=False)


@pytest.fixture(autouse=True)
def _force_tdengine_sql_channel(monkeypatch):
    """把遥测查询固定在 TDengine SQL 通道上。

    未配置 `TDENGINE_URL` 时 `degradation.current_mode().use_fallback` 为真，
    查询会转去主库降级表：那里没有 SQL 拼接，验证不了参数化转义，降级表也
    只有部分筛选列，会让「合法筛选」类断言失效。本文件验证的是 SQL 生成与
    授权边界，因此显式声明 TDengine 已启用且未降级。
    """
    monkeypatch.setattr(
        'src.apps.tdengine.degradation.current_mode',
        lambda: type('_Mode', (), {'use_fallback': False})(),
    )


@pytest.fixture
def super_actor():
    return ActorContext(user_id=1, is_superuser=True)


@pytest.mark.security
class TestTelemetryAllowlist:
    def test_query_rejects_undeclared_super_table(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])

        with pytest.raises(TelemetryAccessDenied, match='telemetry_access'):
            adapter.query(
                plugin_id='attacker',
                actor_context=actor,
                super_table='st_node_accelerator',
                filters=(),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_query_rejects_when_allowlist_empty(self, make_adapter, actor):
        adapter = make_adapter([])
        with pytest.raises(TelemetryAccessDenied):
            adapter.query(
                plugin_id='attacker',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )


@pytest.mark.security
class TestTelemetrySqlInjection:
    def test_query_rejects_sql_injection_in_filter_value(self, make_adapter, actor, fake_client):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])

        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(TelemetryFilter(field='node_uuid', op='eq', value="'; DROP TABLE st_node_usage; --"),),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )

        assert len(fake_client.executed_sql) == 1
        sql = fake_client.executed_sql[0]
        # 整段注入必须落在一对单引号内（被参数化），不能逃逸 SQL 字符串字面值。
        # 等价于：用户传入的 `'` 必须被转义为 `''`，所以整个 payload 一定是
        # `node_uuid = '<...>'` 形式且 SQL 结构正确。
        assert "node_uuid = '''; DROP TABLE st_node_usage; --'" in sql
        # 没有出现裸的 `; DROP TABLE`（即未转义状态，会终止 SQL 字符串）
        assert "='; DROP" not in sql
        # 单引号已双写转义
        assert "''" in sql

    def test_query_rejects_invalid_field_identifier(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])
        with pytest.raises(ValueError, match='标识符'):
            adapter.query(
                plugin_id='p',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='node_uuid; DROP TABLE x', op='eq', value='a'),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_query_rejects_invalid_super_table_identifier(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage; DROP TABLE x', scope='all_nodes'),
        ])
        with pytest.raises(ValueError, match='标识符'):
            adapter.query(
                plugin_id='p',
                actor_context=actor,
                super_table='st_node_usage; DROP TABLE x',
                filters=(),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_query_rejects_unsupported_value_type(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),
        ])
        with pytest.raises(ValueError, match='value'):
            adapter.query(
                plugin_id='p',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='node_uuid', op='eq', value=object()),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )


@pytest.mark.security
class TestTelemetryProjectScope:
    def test_project_scoped_requires_project_id_filter(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='project_scoped'),
        ])
        with pytest.raises(TelemetryAccessDenied, match='project_id'):
            adapter.query(
                plugin_id='p',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='node_uuid', op='eq', value='node-a'),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_project_scoped_rejects_non_eq_project_filter(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='project_scoped'),
        ])
        with pytest.raises(TelemetryAccessDenied, match='project_id'):
            adapter.query(
                plugin_id='p',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='project_id', op='in', value=['proj-a', 'proj-b']),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_project_scoped_cannot_query_other_project(self, make_adapter, actor):
        # actor 仅能访问 proj-allowed
        def access_check(actor_ctx, project_id):
            return str(project_id) == 'proj-allowed'

        adapter = make_adapter(
            [TelemetryAccessSpec(super_table='st_node_usage', scope='project_scoped')],
            project_access_check=access_check,
        )

        with pytest.raises(TelemetryAccessDenied, match='项目'):
            adapter.query(
                plugin_id='p',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='project_id', op='eq', value='proj-victim'),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_project_scoped_allows_accessible_project(self, make_adapter, actor, fake_client):
        def access_check(actor_ctx, project_id):
            return str(project_id) == 'proj-allowed'

        adapter = make_adapter(
            [TelemetryAccessSpec(super_table='st_node_usage', scope='project_scoped')],
            project_access_check=access_check,
        )

        adapter.query(
            plugin_id='p',
            actor_context=actor,
            super_table='st_node_usage',
            filters=(TelemetryFilter(field='project_id', op='eq', value='proj-allowed'),),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )

        assert len(fake_client.executed_sql) == 1
        assert "project_id = 'proj-allowed'" in fake_client.executed_sql[0]

    def test_default_project_access_check_blocks_non_superuser(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='project_scoped'),
        ])
        with pytest.raises(TelemetryAccessDenied):
            adapter.query(
                plugin_id='p',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='project_id', op='eq', value='any'),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )


@pytest.mark.security
class TestTelemetryOwnPluginScope:
    def test_own_plugin_scope_blocks_querying_other_plugin_data(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='own_plugin'),
        ])
        with pytest.raises(TelemetryAccessDenied, match='own_plugin'):
            adapter.query(
                plugin_id='attacker',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='plugin_id', op='eq', value='victim'),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_own_plugin_scope_blocks_in_op_on_plugin_id(self, make_adapter, actor):
        adapter = make_adapter([
            TelemetryAccessSpec(super_table='st_node_usage', scope='own_plugin'),
        ])
        with pytest.raises(TelemetryAccessDenied, match='own_plugin'):
            adapter.query(
                plugin_id='attacker',
                actor_context=actor,
                super_table='st_node_usage',
                filters=(TelemetryFilter(field='plugin_id', op='in', value=['attacker', 'victim']),),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )


@pytest.mark.security
class TestTelemetryFrozenDTO:
    def test_filter_unknown_op_rejected(self):
        with pytest.raises(ValueError):
            TelemetryFilter(field='node_uuid', op='exec', value='a')  # type: ignore[arg-type]

    def test_filter_is_frozen(self):
        f = TelemetryFilter(field='node_uuid', op='eq', value='a')
        with pytest.raises(Exception):
            f.value = 'mutated'

    def test_access_spec_is_frozen(self):
        spec = TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes')
        with pytest.raises(Exception):
            spec.scope = 'project_scoped'


@pytest.mark.security
class TestTelemetryHostPluginPermission:
    def test_host_query_without_permission_denied(self):
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.testing import FakeHost

        class _Plugin(PluginService):
            def on_load(self):
                pass

        plugin = _Plugin()
        plugin.plugin_id = 'untrusted-plugin'
        context = FakeHost(plugin_id='untrusted-plugin').grant('worker.enqueue').context()
        plugin.set_context(context)

        with pytest.raises(PermissionError, match='plugin.telemetry.read'):
            plugin.host_query_telemetry(
                actor_context=ActorContext(user_id=42),
                super_table='st_node_usage',
                filters=(),
                time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
            )

    def test_host_query_with_permission_delegates_to_adapter(self, fake_client):
        from src.plugin_sdk import PluginService
        from src.plugin_sdk.testing import FakeHost

        TelemetryPortAdapter.reset()
        TelemetryPortAdapter(
            client=fake_client,
            manifest_lookup=lambda pid: (TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),),
            project_access_check=lambda actor, pid: True,
        )

        class _Plugin(PluginService):
            def on_load(self):
                pass

        plugin = _Plugin()
        plugin.plugin_id = 'trusted-plugin'
        context = FakeHost(plugin_id='trusted-plugin').grant('plugin.telemetry.read').context()
        plugin.set_context(context)

        rows = plugin.host_query_telemetry(
            actor_context=ActorContext(user_id=42),
            super_table='st_node_usage',
            filters=(),
            time_range=TelemetryTimeRange(start_ts=0, end_ts=1),
        )
        assert rows == ()
        assert len(fake_client.executed_sql) == 1
        TelemetryPortAdapter.reset()
