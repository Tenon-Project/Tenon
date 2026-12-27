"""遥测回退、项目过滤和回迁的集成验证。"""

import asyncio
import os
import socket
import time
import uuid
from contextlib import suppress
from unittest.mock import patch

import pytest
from asgiref.sync import sync_to_async

from src.apps.plugin.core.port_adapters import TelemetryPortAdapter
from src.apps.plugin.ports.command import ActorContext
from src.apps.plugin.ports.telemetry import TelemetryAccessSpec, TelemetryAggregation, TelemetryFilter, TelemetryTimeRange
from src.apps.tdengine import degradation, fallback, recovery
from src.apps.tdengine.client import tdengine_client
from src.apps.tdengine.models import TelemetryNodeUsage, TelemetryPluginMetric
from src.apps.tdengine.query import TDengineQuery


def _metric(project: str, name: str, ts: int) -> dict[str, object]:
    """构造同实体、同毫秒的插件样本。

    Args:
        project: 项目 ID。
        name: 指标名称。
        ts: 采样毫秒时间戳。

    Returns:
        插件指标写入参数字典。
    """
    return dict(plugin_id='sample-plugin', project_id=project, stream='metrics', entity_id='run',
                metric_name=name, sequence=1, numeric_value=0.5, source='worker', partition=0, timestamp_ms=ts)


@pytest.mark.django_db
def test_project_filter_applies_to_main_database(monkeypatch) -> None:
    """已授权项目和全部请求条件共同限制降级查询。

    Args:
        monkeypatch: pytest monkeypatch fixture。
    """
    monkeypatch.setattr(degradation, 'current_mode', lambda: degradation.TdengineMode(False, False))
    ts = 1_799_000_000_000
    for project, name in [('p1', 'loss'), ('p1', 'accuracy'), ('p2', 'loss')]:
        fallback.write_plugin_metric(**_metric(project, name, ts))
    adapter = TelemetryPortAdapter(
        manifest_lookup=lambda _: (TelemetryAccessSpec('st_plugin_metric', 'project_scoped'),),
        project_access_check=lambda _actor, project: project == 'p1',
    )
    try:
        rows = adapter.query(
            'sample-plugin', ActorContext(user_id=11), 'st_plugin_metric',
            (TelemetryFilter('project_id', 'eq', 'p1'), TelemetryFilter('stream', 'in', ('metrics',)),
             TelemetryFilter('metric_name', 'in', ('loss',))),
            TelemetryTimeRange(ts // 1000, ts // 1000),
        )
        assert [(dict(row.tags)['project_id'], dict(row.values)['metric_name']) for row in rows] == [('p1', 'loss')]
        assert TelemetryPluginMetric.objects.count() == 3
    finally:
        TelemetryPortAdapter.reset()


@pytest.mark.django_db(transaction=True)
def test_replay_keeps_newer_version_written_during_remote_io(monkeypatch) -> None:
    """回放期间写入同一行的新样本，远端回执不能删除新版本。

    Args:
        monkeypatch: pytest monkeypatch fixture。
    """
    monkeypatch.setattr(degradation, 'is_tdengine_enabled', lambda: True)
    sample = TelemetryNodeUsage.objects.create(node_uuid=str(uuid.uuid4()), ts=1_799_000_000_000, cpu_usage=10)

    async def replay(**kwargs) -> bool:
        """模拟回放时同键样本被刷新。

        Args:
            **kwargs: 写入关键字参数。

        Returns:
            恒为 True。
        """
        await sync_to_async(TelemetryNodeUsage.objects.filter(pk=sample.pk).update)(cpu_usage=29)
        return True

    with patch.object(TDengineQuery, 'write_node_usage', replay):
        result = asyncio.run(recovery.migrate_pending())
    assert result == [recovery.FamilyMigrationResult('node_usage', 1, 0, 1)]
    sample.refresh_from_db()
    assert sample.cpu_usage == 29


@pytest.mark.e2e
@pytest.mark.django_db(transaction=True)
def test_real_tdengine_merges_and_replays_same_millisecond_metrics(settings, monkeypatch) -> None:
    """真实 TDengine REST 断连后保留同毫秒指标并完成回迁。

    Args:
        settings: pytest-django settings fixture。
        monkeypatch: pytest monkeypatch fixture。
    """
    endpoint = os.getenv('SM_TEST_TDENGINE_URL')
    if not endpoint:
        pytest.skip('需要隔离的 TDengine 测试实例')
    monkeypatch.delenv('TDENGINE_URL', raising=False)
    monkeypatch.delenv('TDENGINE_DB', raising=False)
    original_config = settings.TDENGINE
    database = 'fallback_' + uuid.uuid4().hex[:12]
    settings.TDENGINE = {**original_config, 'URL': endpoint, 'DATABASE': database}
    tdengine_client.reconfigure()
    degradation._cache_clear_degraded()
    ts = int(time.time()) * 1000
    node_uuid = str(uuid.uuid4())
    window = TelemetryTimeRange(ts // 1000, ts // 1000)
    adapter = TelemetryPortAdapter(manifest_lookup=lambda _: (TelemetryAccessSpec('st_plugin_metric', 'own_plugin'),))

    def read_metrics() -> set[str]:
        """通过插件宿主入口读取真实指标。

        Returns:
            查询到的指标名称集合。
        """
        rows = adapter.query('sample-plugin', ActorContext(user_id=11), 'st_plugin_metric',
                             (TelemetryFilter('project_id', 'eq', 'p1'),), window)
        return {dict(row.values)['metric_name'] for row in rows}

    try:
        asyncio.run(tdengine_client._raw_aexecute(f'CREATE DATABASE {database} VGROUPS 1'))
        assert asyncio.run(TDengineQuery.write_plugin_metric(**_metric('p1', 'online', ts)))
        assert tdengine_client.insert(
            "INSERT INTO d_fallback_legacy_metric USING st_plugin_metric "
            f"TAGS ('sample-plugin', 'p1', 'metrics', 'run') VALUES ({ts}, 'online', 1, 9.5, 'worker', 0)"
        )
        assert read_metrics() == {'online'}
        with socket.socket() as unavailable:
            unavailable.bind(('127.0.0.1', 0))
            settings.TDENGINE['URL'] = f'http://127.0.0.1:{unavailable.getsockname()[1]}'
            tdengine_client.reconfigure()
            assert asyncio.run(TDengineQuery.write_plugin_metric(**_metric('p1', 'offline_a', ts)))
            assert asyncio.run(TDengineQuery.write_plugin_metric(**_metric('p1', 'offline_b', ts)))
            for index, port in enumerate(('eth0.100', 'eth0-100')):
                fallback.TelemetryNetworkUsage.objects.create(node_uuid=node_uuid, ts=ts, port_name=port, bytes_sent=index + 1)
            assert degradation.current_mode().degraded
            assert read_metrics() == {'offline_a', 'offline_b'}

        settings.TDENGINE['URL'] = endpoint
        tdengine_client.reconfigure()
        degradation._cache_clear_degraded()
        assert read_metrics() == {'online', 'offline_a', 'offline_b'}
        assert recovery.run_recovery_job()['migrated'] == {'network': 2, 'plugin_metric': 2}
        assert read_metrics() == {'online', 'offline_a', 'offline_b'}
        summary = adapter.query('sample-plugin', ActorContext(user_id=11), 'st_plugin_metric', (), window,
                                TelemetryAggregation('count'))
        assert dict(summary[0].values)['numeric_value'] == 3
        summary = adapter.query('sample-plugin', ActorContext(user_id=11), 'st_plugin_metric', (), window,
                                TelemetryAggregation('sum'))
        assert dict(summary[0].values)['numeric_value'] == 1.5
        network = asyncio.run(TDengineQuery.query_network_usage(node_uuid, ts, ts))
        assert {row['port_name']: row['bytes_sent'] for row in network} == {'eth0.100': 1, 'eth0-100': 2}
        assert not TelemetryPluginMetric.objects.exists()
        assert recovery.run_recovery_job()['migrated'] == {}
    finally:
        TelemetryPortAdapter.reset()
        degradation._cache_clear_degraded()
        settings.TDENGINE['URL'] = endpoint
        tdengine_client.reconfigure()
        with suppress(Exception):
            asyncio.run(tdengine_client._raw_aexecute(f'DROP DATABASE IF EXISTS {database}'))
        settings.TDENGINE = original_config
        tdengine_client.reconfigure()
