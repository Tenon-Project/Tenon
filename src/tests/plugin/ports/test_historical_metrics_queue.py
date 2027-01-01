from threading import Event
import time

import pytest

from src.apps.plugin.core.historical_metrics import HistoricalMetricsQueue, _write_records
from src.apps.plugin.core.port_adapters import TelemetryPortAdapter
from src.apps.plugin.ports.telemetry import TelemetryAccessDenied, TelemetryMetricSample, TelemetryWriteSpec


def _wait_idle(queue):
    deadline = time.monotonic() + 3
    while queue.stats()["outstanding_batches"] and time.monotonic() < deadline:
        time.sleep(.005)
    assert queue.stats()["outstanding_batches"] == 0


def test_blocking_history_io_does_not_block_submit_and_queue_is_bounded():
    entered, release = Event(), Event()

    def writer(records):
        entered.set()
        assert release.wait(3)
        raise ConnectionError("history store offline")

    queue = HistoricalMetricsQueue(writer, max_batches=2, max_bytes=1024)
    records = [{"metric_name": "latency", "numeric_value": 1}]
    try:
        assert queue.submit(records) == 1
        assert entered.wait(1)
        started = time.monotonic()
        assert queue.submit(records) == 1
        assert queue.submit(records) == 0
        assert time.monotonic() - started < .5
        assert queue.stats()["outstanding_batches"] == 2
        release.set()
        _wait_idle(queue)
        assert queue.stats()["written"] == 0
        assert queue.stats()["dropped"] == 3
    finally:
        release.set()
        queue.close()


def test_byte_budget_and_recovery_after_failure():
    attempts = []
    def writer(records):
        attempts.extend(records)
        if len(attempts) == 1:
            raise ValueError("bad sample")
        return len(records)

    queue = HistoricalMetricsQueue(writer, max_bytes=128)
    try:
        assert queue.submit([{"metric_name": "x" * 160}]) == 0
        assert queue.submit([{"metric_name": "first"}]) == 1
        _wait_idle(queue)
        assert queue.submit([{"metric_name": "second"}]) == 1
        _wait_idle(queue)
        assert queue.stats()["written"] == 1
        assert queue.stats()["dropped"] == 2
        assert queue.stats()["outstanding_bytes"] == 0
    finally:
        queue.close()
    assert queue.submit([{"metric_name": "after close"}]) == 0


def test_async_adapter_preserves_declared_stream_and_bound_identity(monkeypatch):
    received = []
    class Queue:
        def submit(self, records):
            received.extend(records)
            return len(records)
    monkeypatch.setattr("src.apps.plugin.core.historical_metrics.historical_metrics", Queue())
    monkeypatch.setattr("src.apps.plugin.core.port_adapters._manifest_telemetry_write",
                        lambda plugin: (TelemetryWriteSpec(stream="metrics"),))
    adapter = TelemetryPortAdapter()
    sample = TelemetryMetricSample("entity", "load", 0, 1.0, "test", 0, 123)
    try:
        assert adapter.enqueue_metrics("plugin-x", "project", "metrics", (sample,)) == 1
        assert received[0]["plugin_id"] == "plugin-x"
        assert received[0]["timestamp_ms"] == 123
        with pytest.raises(TelemetryAccessDenied):
            adapter.enqueue_metrics("plugin-x", "project", "undeclared", (sample,))
        assert len(received) == 1
    finally:
        TelemetryPortAdapter.reset()


def test_configured_degraded_history_does_not_spill_into_primary(monkeypatch):
    from src.apps.tdengine.degradation import TdengineMode
    monkeypatch.setattr("src.apps.tdengine.degradation.current_mode", lambda: TdengineMode(True, True))
    def unexpected(*args, **kwargs):
        pytest.fail("configured outage must not spill history to primary DB")
    monkeypatch.setattr("src.apps.tdengine.query.TDengineQuery.write_plugin_metrics", unexpected)
    assert _write_records([{"metric_name": "sample"}]) == 0


def test_new_gateway_operation_uses_existing_permission_and_rate_limit(monkeypatch):
    from types import SimpleNamespace
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.plugin_sdk.errors import PluginRateLimitError

    class Adapter:
        def enqueue_metrics(self, **kwargs):
            assert kwargs["plugin_id"] == "plugin-x"
            return len(kwargs["samples"])
        write_metrics = enqueue_metrics
        write_history_metrics = enqueue_metrics

    monkeypatch.setattr("src.apps.plugin.core.port_adapters.default_telemetry_port_adapter", Adapter)
    plugin = SimpleNamespace(plugin_id="plugin-x",
        context=SimpleNamespace(capability_set=None, permissions=[]))
    gateway = PluginCapabilityGateway(plugin, {})
    sample = TelemetryMetricSample("entity", "load", 0, 1.0, "test", 0, 123)
    for operation in ("telemetry.enqueue_metrics", "telemetry.write_history_metrics"):
        with pytest.raises(PermissionError, match="plugin.telemetry.write"):
            gateway.call(operation, "metrics", (sample,))
    plugin.context.permissions = ["plugin.telemetry.write"]
    for _ in range(20):
        assert gateway.call("telemetry.write_metrics", "metrics", (sample,)) == 1
        assert gateway.call("telemetry.enqueue_metrics", "metrics", (sample,)) == 1
        assert gateway.call("telemetry.write_history_metrics", "metrics", (sample,)) == 1
    with pytest.raises(PluginRateLimitError):
        gateway.call("telemetry.enqueue_metrics", "metrics", (sample,))


def test_unconfigured_mode_preserves_intentional_primary_storage(monkeypatch):
    from src.apps.tdengine.degradation import TdengineMode
    monkeypatch.setattr("src.apps.tdengine.degradation.current_mode", lambda: TdengineMode(False, False))
    seen = []
    async def writer(records, *, allow_fallback):
        seen.append(allow_fallback)
        return len(records)
    monkeypatch.setattr("src.apps.tdengine.query.TDengineQuery.write_plugin_metrics", writer)
    assert _write_records([{"metric_name": "sample"}]) == 1
    assert seen == [True]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("operation", ["enqueue_metrics", "write_history_metrics"])
def test_enqueue_rejects_plugin_data_transaction(monkeypatch, operation):
    from src.apps.plugin.core.data_transactions import begin_plugin_data_transaction, finish_plugin_data_transaction
    from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
    from src.plugin_sdk.errors import PluginConflictError

    monkeypatch.setattr("src.apps.plugin.core.port_adapters._manifest_telemetry_write",
                        lambda plugin: (TelemetryWriteSpec(stream="metrics"),))
    identity = PluginInvocationIdentity(caller_plugin_id="metrics", final_user_id=None,
        project_ids=(), invocation_id="transaction", source="worker", delegation_id="")
    adapter = TelemetryPortAdapter()
    begin_plugin_data_transaction("metrics", identity)
    try:
        with pytest.raises(PluginConflictError):
            getattr(adapter, operation)("metrics", "project", "metrics",
                                       (TelemetryMetricSample("entity", "load", 0, 1.0, "test", 0),))
    finally:
        finish_plugin_data_transaction("metrics", identity, rollback=True)
        TelemetryPortAdapter.reset()



@pytest.mark.parametrize("error_name", ["TDengineHistoryBusyError", "TDengineHistoryTimeoutError"])
def test_history_query_busy_is_retryable_without_primary_query_or_global_degrade(monkeypatch, error_name):
    from src.apps.tdengine import client, degradation
    from src.apps.plugin.ports.telemetry import TelemetryAccessSpec, TelemetryTimeRange
    from src.apps.plugin.ports.command import ActorContext
    from src.plugin_sdk.errors import PluginUnavailableError
    def fail(*args, **kwargs):
        raise getattr(client, error_name)("isolated historical query full")
    class Client:
        query = staticmethod(fail)
    adapter = TelemetryPortAdapter(client=Client(), manifest_lookup=lambda _: (
        TelemetryAccessSpec(super_table="st_node_usage", scope="all_nodes"),))
    monkeypatch.setattr(degradation, "current_mode", lambda: degradation.TdengineMode(True, False))
    monkeypatch.setattr(degradation, "mark_degraded", lambda *_: pytest.fail("busy must not degrade globally"))
    monkeypatch.setattr(adapter, "_query_fallback", lambda *a, **kw: pytest.fail("busy must not spill into primary"))
    try:
        with pytest.raises(PluginUnavailableError) as exc:
            adapter.query("plugin-x", ActorContext(user_id=1), "st_node_usage", (), TelemetryTimeRange(0,1))
        assert exc.value.retryable and exc.value.retry_after == 2
    finally:
        TelemetryPortAdapter.reset()


def test_sync_history_writes_only_confirmed_counts_and_shares_gate():
    entered, release = Event(), Event()
    def writer(records):
        entered.set()
        assert release.wait(3)
        return len(records)
    queue = HistoricalMetricsQueue(writer)
    records = [{"metric_name":"test","numeric_value":1}]
    try:
        assert queue.submit(records) == 1
        assert entered.wait(1)
        assert queue.write_now(records) == 0
        assert queue.stats()["synchronous_dropped"] == 1
        release.set()
        _wait_idle(queue)
        assert queue.write_now(records) == 1
        assert queue.stats()["synchronous_written"] == 1
        assert queue.stats()["written"] == 1
    finally:
        release.set()
        queue.close()


def test_sync_history_configured_outage_drops_without_primary(monkeypatch):
    from src.apps.tdengine import degradation
    monkeypatch.setattr(degradation,"current_mode",lambda: degradation.TdengineMode(True,True))
    monkeypatch.setattr("src.apps.tdengine.query.TDengineQuery.write_plugin_metrics",
                        lambda *a, **k: pytest.fail("no history spill during configured outage"))
    queue=HistoricalMetricsQueue()
    try:
        assert queue.write_now([{"metric_name":"test","numeric_value":1}])==0
        assert queue.stats()["synchronous_dropped"]==1
    finally:
        queue.close()
