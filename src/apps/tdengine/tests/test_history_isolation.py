"""Bounded degradation for node history, separate from reliable plugin metrics."""
import json
from unittest.mock import MagicMock, patch

from django.db import connection
from django.test import TestCase
from django.test.utils import CaptureQueriesContext

from src.apps.node_manager.workers.telemetry_fallback import TelemetryFallbackConsumer
from src.apps.tdengine import degradation, fallback
from src.apps.tdengine.models import TelemetryCpuCoreUsage, TelemetryPluginMetric


class HistoryIsolationTests(TestCase):
    def test_configured_stream_discards_node_history_preserves_plugin_metrics(self):
        node = "aaaabbbb-2222-3333-4444-555555555555"
        timestamp = 1799000000000
        TelemetryCpuCoreUsage.objects.create(node_uuid=node, ts=timestamp, core_index=1, usage=1)
        stream = MagicMock()
        historical = (b"1-1", {"table": "st_node_cpu_core", "node_uuid": node,
            "payload": json.dumps({"rows": [{"ts": timestamp, "core_index": 2, "usage": 2}]})})
        metric = (b"1-2", {"table": "st_plugin_metric", "node_uuid": node,
            "payload": json.dumps({"ts": timestamp, "plugin_id": "p", "project_id": "p",
                "stream": "metrics", "entity_id": "run", "metric_name": "loss", "sequence": 1,
                "partition": 0, "numeric_value": 0.1})})
        stream.xautoclaim.return_value = (b"0-0", [historical, metric], [])
        before = degradation.history_drop_counts().get("cpu_core", 0)
        consumer = TelemetryFallbackConsumer(redis_factory=lambda: stream)
        with patch.object(degradation, "is_tdengine_enabled", return_value=True):
            self.assertEqual(consumer.run_once(), 1)
        self.assertEqual(TelemetryCpuCoreUsage.objects.count(), 1)
        self.assertEqual(TelemetryPluginMetric.objects.count(), 1)
        self.assertEqual(degradation.history_drop_counts()["cpu_core"], before + 1)
        stream.xack.assert_called_once_with(consumer.stream_key, consumer.group_name, b"1-1", b"1-2")

    def test_limit_is_pushed_down_and_does_not_silently_truncate(self):
        node = "aaaabbbb-2222-3333-4444-555555555555"
        timestamp = 1799000000000
        TelemetryCpuCoreUsage.objects.bulk_create([
            TelemetryCpuCoreUsage(node_uuid=node, ts=timestamp + i, core_index=0, usage=1)
            for i in range(5)
        ])
        with patch.object(fallback, "MAX_FALLBACK_QUERY_ROWS", 3), CaptureQueriesContext(connection) as queries:
            with self.assertRaises(fallback.TelemetryFallbackLimitExceeded):
                fallback.query_telemetry("st_node_cpu_core", (("node_uuid", "eq", node),), timestamp, timestamp+5)
        self.assertTrue(any("LIMIT 4" in item["sql"] for item in queries))
