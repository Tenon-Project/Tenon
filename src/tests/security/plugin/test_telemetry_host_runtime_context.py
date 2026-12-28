"""受权遥测 I/O 使用宿主上下文，返回后仍限制插件后台任务。"""
import asyncio

import pytest

from src.apps.plugin.core import sandbox
from src.apps.plugin.core.port_adapters import TelemetryPortAdapter
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context, runtime_guard
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.telemetry import (
    TelemetryAccessDenied, TelemetryAccessSpec, TelemetryMetricSample, TelemetryTimeRange, TelemetryWriteSpec,
)


@pytest.fixture(autouse=True)
def _force_tdengine_sql_channel(monkeypatch):
    """本文件验证宿主机上下文与沙箱边界，不走主库降级通道。

    未配置 `TDENGINE_URL` 时查询会转去降级表，而降级表要求显式作用域筛选；
    这些用例传的是空 filters，本该验证「授权后的 SQL 查询」路径。
    """
    monkeypatch.setattr(
        'src.apps.tdengine.degradation.current_mode',
        lambda: type('_Mode', (), {'use_fallback': False})(),
    )


@pytest.mark.asyncio
async def test_authorized_telemetry_can_create_transport_tasks_without_granting_plugin_async(monkeypatch):
    """受权遥测查询可创建传输任务，但不给插件开放后台异步权限。"""
    tasks = []
    original_import = sandbox.ORIGINAL_IMPORT

    def check_host_import(name, *args):
        """校验宿主模块导入发生在插件运行上下文之外。"""
        if name == 'src.apps.tdengine.query':
            assert sandbox._active_runtime_context() is None
        return original_import(name, *args)

    monkeypatch.setattr(sandbox, 'ORIGINAL_IMPORT', check_host_import)

    class Client:
        """查询替身，返回空结果并记录传输任务。"""

        def query(self, sql):
            """记录一个传输任务后返回空列表。"""
            tasks.append(asyncio.create_task(asyncio.sleep(0)))
            return []

    adapter = TelemetryPortAdapter(client=Client(), manifest_lookup=lambda _plugin: (
        TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),))
    token = enter_plugin_context('metrics-reader', ['plugin.telemetry.read'], '/tmp/metrics-reader', False)
    try:
        with runtime_guard():
            assert adapter.query('metrics-reader', ActorContext(user_id=1), 'st_node_usage', (), TelemetryTimeRange(0, 1)) == ()
            coroutine = asyncio.sleep(0)
            try:
                with pytest.raises(PermissionError, match='后台异步任务'):
                    asyncio.create_task(coroutine)
            finally:
                coroutine.close()
            with pytest.raises(TelemetryAccessDenied):
                adapter.query('metrics-reader', ActorContext(user_id=1), 'st_undeclared', (), TelemetryTimeRange(0, 1))
    finally:
        exit_plugin_context(token)
        await asyncio.gather(*tasks)
        TelemetryPortAdapter.reset()
    assert len(tasks) == 1


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize('operation', ['read', 'write'])
def test_telemetry_transport_is_rejected_inside_plugin_data_transaction(monkeypatch, operation):
    """插件数据事务内禁止遥测传输通道（读与写均拒绝）。"""
    from src.apps.plugin.core.data_transactions import begin_plugin_data_transaction, finish_plugin_data_transaction
    from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
    from src.plugin_sdk.errors import PluginConflictError

    class Transport:
        """传输替身，记录查询与写入调用。"""

        calls = []

        def query(self, sql):
            """记录 SQL 并返回空列表。"""
            self.calls.append(sql)
            return []

        def insert_plugin_metrics(self, records):
            """记录写入的指标样本。"""
            self.calls.append(records)
            return 1

    transport = Transport()
    monkeypatch.setattr('src.apps.plugin.core.port_adapters._manifest_telemetry_write',
        lambda _plugin: (TelemetryWriteSpec(stream='metrics'),))
    adapter = TelemetryPortAdapter(client=transport, metric_writer=transport,
        manifest_lookup=lambda _plugin: (TelemetryAccessSpec(super_table='st_node_usage', scope='all_nodes'),))
    identity = PluginInvocationIdentity(caller_plugin_id='metrics', final_user_id=None,
        project_ids=(), invocation_id='transaction', source='worker', delegation_id='')
    begin_plugin_data_transaction('metrics', identity)
    try:
        with pytest.raises(PluginConflictError):
            if operation == 'read':
                adapter.query('metrics', ActorContext(user_id=1), 'st_node_usage', (), TelemetryTimeRange(0, 1))
            else:
                adapter.write_metrics('metrics', 'project', 'metrics', (TelemetryMetricSample('entity', 'load', 0, 1.0, 'test', 0),))
    finally:
        finish_plugin_data_transaction('metrics', identity, rollback=True)
        TelemetryPortAdapter.reset()
    assert transport.calls == []


@pytest.mark.asyncio
async def test_metric_writer_restores_sandbox_even_when_transport_fails(monkeypatch):
    """传输失败时指标写入仍能恢复沙箱上下文。"""
    tasks = []

    class Writer:
        """写入替身，创建任务后抛出连接错误。"""

        def insert_plugin_metrics(self, records):
            """记录传输任务并模拟隔离传输失败。"""
            tasks.append(asyncio.create_task(asyncio.sleep(0)))
            raise ConnectionError('isolated transport failure')

    monkeypatch.setattr('src.apps.plugin.core.port_adapters._manifest_telemetry_write',
        lambda _plugin: (TelemetryWriteSpec(stream='metrics'),))
    adapter = TelemetryPortAdapter(metric_writer=Writer())
    sample = TelemetryMetricSample('entity', 'load', 0, 1.0, 'test', 0)
    token = enter_plugin_context('metrics-writer', ['plugin.telemetry.write'], '/tmp/metrics-writer', False)
    try:
        with runtime_guard():
            with pytest.raises(ConnectionError, match='isolated transport failure'):
                adapter.write_metrics('metrics-writer', 'project', 'metrics', (sample,))
            coroutine = asyncio.sleep(0)
            try:
                with pytest.raises(PermissionError, match='后台异步任务'):
                    asyncio.create_task(coroutine)
            finally:
                coroutine.close()
            with pytest.raises(TelemetryAccessDenied):
                adapter.write_metrics('metrics-writer', 'project', 'undeclared', (sample,))
    finally:
        exit_plugin_context(token)
        await asyncio.gather(*tasks)
        TelemetryPortAdapter.reset()
    assert len(tasks) == 1
