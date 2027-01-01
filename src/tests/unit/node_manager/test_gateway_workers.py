"""node_cache 与网关 Redis Stream 消费者（GatewayEventsConsumer / TelemetryFallbackConsumer）单元测试。"""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from django.test import override_settings

from src.apps.audit.models import Audit
from src.apps.node_manager.models import Node_BaseInfo, Node_TerminalRecord, NodeSystemProfile
from src.apps.node_manager.utils.node_cache import (
    delete_node_usage,
    get_node_usage,
    get_node_usage_many,
    sync_node_alarm_rule_cache,
    sync_node_init_config_cache,
)
from src.apps.node_manager.workers.gateway_events import GatewayEventsConsumer
from src.apps.node_manager.workers.telemetry_fallback import (
    FALLBACK_TABLE_HANDLERS,
    TelemetryFallbackConsumer,
)
from src.apps.tdengine.models import (
    TelemetryAcceleratorProcess,
    TelemetryAcceleratorUsage,
    TelemetryCpuCoreUsage,
    TelemetryNetworkUsage,
    TelemetryNodeDiskHealth,
    TelemetryNodeUsage,
    TelemetryPluginMetric,
)
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class NodeCacheAndGatewayWorkersTests(BaseTestCase):
    """验证 node_cache 工具与网关 Redis Stream 消费者的行为。"""

    def test_dashboard_reads_latest_session_and_first_open_warning_in_one_query(self):
        from src.apps.node_manager import dashboard
        from src.apps.node_manager.models import Node
        from src.apps.audit.models import Node_Session_Log

        node = self.create_node("health-online")
        self.create_node("health-missing")
        Node_BaseInfo.objects.create(node=node, online=True)
        Node_Session_Log.objects.create(node=node, action=1, ip="192.0.2.1")
        Node_Session_Log.objects.create(node=node, action=1, ip="192.0.2.2")
        self.create_node_event(node, level="Warning", description="CPU")
        self.create_node_event(node, level="Error", description="Memory")
        with patch.object(dashboard, "_request_user", return_value=self.admin_user), patch.object(
            dashboard, "_visible_nodes", return_value=Node.objects.filter(name__startswith="health-")
        ), patch.object(dashboard.authz, "check_user_permission", return_value=False), self.assertNumQueries(1):
            rows = {row["name"]: row for row in dashboard.node_list_provider(None, {}, {})["items"]}
        self.assertEqual(rows["health-online"]["auth_ip"], "192.0.2.2")
        self.assertEqual(rows["health-online"]["warning"], "Warning")
        self.assertIsNone(rows["health-missing"]["online"])

    def test_usage_batches_preserve_raw_precedence_and_misses(self):
        redis = MagicMock()
        redis.mget.side_effect = lambda keys: [
            b'{"cpu":1}' if key.endswith("_abc") else b"invalid" for key in keys
        ]
        with patch("src.apps.node_manager.utils.node_cache._raw_redis", return_value=redis), patch(
            "src.apps.node_manager.utils.node_cache.cache.get_many",
            side_effect=lambda keys: {key: {"cpu": 2} for key in keys if key.endswith("_1")},
        ) as fallback:
            values = get_node_usage_many(["ABC", "ABC", "", *map(str, range(299))])
            self.assertEqual(values, {"ABC": {"cpu": 1}, "1": {"cpu": 2}})
            self.assertEqual(redis.mget.call_count, 2)
            self.assertEqual(fallback.call_count, 2)
            redis.get.assert_not_called()

    def test_node_usage_and_config_sync_with_raw_redis(self):
        """节点用量缓存读写删除及告警规则、初始化配置缓存同步。"""
        node = self.create_node("cache-sync-node")
        node_uuid = str(node.uuid).lower()
        store: dict[str, bytes] = {}
        pipe = MagicMock()
        pipe.set.side_effect = lambda k, v, ex=None: store.__setitem__(k, v.encode("utf-8"))

        fake_redis = MagicMock()
        fake_redis.get.side_effect = lambda k: store.get(k)
        fake_redis.delete.side_effect = lambda k: store.pop(k, None)
        fake_redis.set.side_effect = lambda k, v, ex=None: store.__setitem__(k, v.encode("utf-8"))
        fake_redis.pipeline.return_value = pipe

        store[f"NodeUsageData_{node_uuid}"] = json.dumps({"cpu": {"usage": 33.5}}).encode("utf-8")
        with patch("src.apps.node_manager.utils.node_cache.get_redis_client", return_value=fake_redis):
            self.assertEqual(get_node_usage(node_uuid), {"cpu": {"usage": 33.5}})
            delete_node_usage(node_uuid)
            self.assertIsNone(get_node_usage(node_uuid))

            alarm_snap = sync_node_alarm_rule_cache(node_uuid)
            self.assertIn(f"sm:node:alarm_rule:{node_uuid}", store)
            self.assertFalse(alarm_snap["enable"])

            with patch("src.apps.group.group_task.api.group_task.by_node_uuid_get_task", return_value=[]):
                sync_node_init_config_cache(node_uuid, mark_stale=True, push_rpc=False)
            self.assertIn(f"sm:gw:init_config:{node_uuid}", store)
            self.assertEqual(store[f"sm:gw:config_stale:{node_uuid}"], b"1")

    def test_gateway_quarantines_invalid_events_but_retries_connection_errors(self):
        """数据错误事件进入隔离区，连接类错误保留待重试不 ACK。"""
        from django.db import DataError, OperationalError

        for kind, error in (
            ("node.inventory_reported", DataError),
            ("node.inventory_reported", OperationalError),
            ("node.disconnected", DataError),
        ):
            client = MagicMock()
            client.xautoclaim.return_value = ("0-0", [(b"1-0", {b"event_type": kind.encode()})])
            client.eval.return_value = 1
            consumer = GatewayEventsConsumer()
            with patch.object(consumer, "process_entry", side_effect=error("failure")):
                consumer._reclaim_stale(client, count=1)
            self.assertEqual(client.eval.called, error is DataError)
            client.xack.assert_not_called()

    def test_gateway_events_consumer_reclaims_pending_before_new_messages(self):
        """消费者崩溃遗留的 pending 消息必须先 XAUTOCLAIM 重放并 ACK。"""
        fake_redis = MagicMock()
        fake_redis.xautoclaim.return_value = (
            "0-0",
            [(b"9-0", {b"event_type": b"unknown.event", b"node_uuid": b"x", b"payload": b"{}"})],
            [],
        )
        fake_redis.xreadgroup.return_value = []
        consumer = GatewayEventsConsumer(redis_factory=lambda: fake_redis)

        processed = consumer.run_once(count=10, block_ms=1)

        self.assertEqual(processed, 1)
        fake_redis.xautoclaim.assert_called_once_with(
            consumer.stream_key,
            consumer.group_name,
            consumer.consumer_name,
            min_idle_time=60_000,
            start_id="0-0",
            count=10,
        )
        fake_redis.xack.assert_called_once_with(consumer.stream_key, consumer.group_name, b"9-0")

    def test_gateway_events_consumer_end_to_end_dispatch_and_xack(self):
        """端到端分发上线、清单、终端会话与异步事件，并逐条 ACK。"""
        node = self.create_node("gw-worker-node")
        node_uuid = str(node.uuid)
        Node_BaseInfo.objects.create(node=node, online=False)

        entries = [
            (
                b"1-0",
                {
                    b"event_type": b"node.online",
                    b"node_uuid": node_uuid.encode(),
                    b"payload": json.dumps({
                        "remote_addr": "10.0.0.10:5555",
                        "capabilities": ["execute:run_shell"],
                        "safe_flags": {"system_maintenance": True},
                    }).encode(),
                },
            ),
            (
                b"2-0",
                {
                    b"event_type": b"node.inventory_reported",
                    b"gateway_id": b"gateway-fixture",
                    b"node_uuid": node_uuid.encode(),
                    b"payload": json.dumps({
                        "refresh_info": {
                            "hostname": "gw-worker-host",
                            "system": "Linux",
                            "system_release": "6.8",
                            "memory_total": 8192,
                            "cpu": {"architecture": "x86_64", "core": 4, "processor": 4},
                            "system_profile": {"os_family": "linux", "product_name": "Debian", "support_state": "supported"},
                        },
                        "mig_inventory": {"gpus": []},
                    }).encode(),
                },
            ),
            (
                b"3-0",
                {
                    b"event_type": b"terminal.session_created",
                    b"node_uuid": node_uuid.encode(),
                    b"payload": json.dumps({"session_id": "term-gw-1", "user_id": self.admin_user.id, "client_ip": "10.1.1.2"}).encode(),
                },
            ),
            (
                b"4-0",
                {
                    b"event_type": b"terminal.session_closed",
                    b"node_uuid": node_uuid.encode(),
                    b"payload": json.dumps({"session_id": "term-gw-1", "user_id": self.admin_user.id, "duration_seconds": 5, "reason": "eof"}).encode(),
                },
            ),
            (
                b"5-0",
                {
                    b"event_type": b"node.async_event",
                    b"node_uuid": node_uuid.encode(),
                    b"payload": json.dumps({
                        "payload_kind": "action_failed",
                        "action_failed": {"request_id": "req-async-1", "error": "err", "error_code": "E_FAIL"},
                    }).encode(),
                },
            ),
            (
                b"6-0",
                {
                    b"event_type": b"node.online",
                    b"node_uuid": node_uuid.encode(),
                    b"payload": b"{malformed-json",
                },
            ),
        ]

        fake_redis = MagicMock()
        fake_redis.xreadgroup.return_value = [(b"sm:gateway:events", entries)]
        consumer = GatewayEventsConsumer(redis_factory=lambda: fake_redis)

        with (
            patch("src.apps.workers.task_queue.TaskQueue.enqueue") as mock_enqueue,
            patch("src.apps.core.realtime.pending_result.pending_result_store.resolve") as mock_resolve,
            patch("src.apps.screen.utils.screenUtil.node_go_online"),
            patch("src.apps.plugin.core.manager.plugin_manager.sync_enabled_node_plugins_for_node"),
            patch("src.apps.plugin.core.manager.plugin_manager.sync_disabled_plugins_for_node"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            processed = consumer.run_once(count=50, block_ms=10)

        self.assertEqual(processed, 6)
        self.assertEqual(fake_redis.xack.call_count, 6)

        node.refresh_from_db()
        base_info = Node_BaseInfo.objects.get(node=node)
        self.assertTrue(base_info.online)
        self.assertEqual(base_info.hostname, "gw-worker-host")
        self.assertEqual(node.capabilities, ["execute:run_shell"])
        self.assertEqual(node.safe_flags, {"system_maintenance": True})
        self.assertTrue(NodeSystemProfile.objects.filter(node=node, product_name="Debian").exists())
        mock_enqueue.assert_called_once()
        self.assertEqual(mock_enqueue.call_args.kwargs["payload"]["stream_id"], "2-0")
        self.assertEqual(mock_enqueue.call_args.kwargs["payload"]["stream_gateway_id"], "gateway-fixture")
        self.assertTrue(Node_TerminalRecord.objects.filter(node=node, session_id="term-gw-1").exists())
        audit_row = Audit.objects.filter(action_id="node_manager.terminal_session_closed").first()
        self.assertIsNotNone(audit_row)
        self.assertIn("term-gw-1", audit_row.content)
        mock_resolve.assert_called_once_with("req-async-1", {"ok": False, "error": "err", "error_code": "E_FAIL"})

    def test_telemetry_fallback_consumer_inserts_all_7_tables_and_is_idempotent(self):
        """降级消费者覆盖全部 7 张遥测表，重放同一批次幂等不翻倍。"""
        self.assertEqual(
            set(FALLBACK_TABLE_HANDLERS.keys()),
            {
                "st_node_usage",
                "st_node_cpu_core",
                "st_node_network",
                "st_node_accelerator",
                "st_node_disk_health",
                "st_node_accelerator_process",
                "st_plugin_metric",
            },
        )
        node_uuid = "fb-node-001"
        ts = 1_700_000_000_000
        entries = [
            (b"1-1", {b"table": b"st_node_usage", b"node_uuid": node_uuid.encode(), b"payload": json.dumps({"ts": ts, "cpu_usage": 42, "memory_used": 1000, "swap_used": 0, "disk_io_read": 1, "disk_io_write": 2, "loadavg_1m": 0.5, "loadavg_5m": 0.4, "loadavg_15m": 0.3}).encode()}),
            (b"1-2", {b"table": b"st_node_cpu_core", b"node_uuid": node_uuid.encode(), b"payload": json.dumps({"ts": ts, "core_index": 0, "usage": 40.5}).encode()}),
            (b"1-3", {b"table": b"st_node_network", b"node_uuid": node_uuid.encode(), b"payload": json.dumps({"ts": ts, "port_name": "eth0", "bytes_sent": 10, "bytes_recv": 20}).encode()}),
            (b"1-4", {b"table": b"st_node_accelerator", b"node_uuid": node_uuid.encode(), b"payload": json.dumps({"ts": ts, "accelerator_id": "GPU-0", "accelerator_type": "gpu", "usage": 80.0}).encode()}),
            (b"1-5", {b"table": b"st_node_disk_health", b"node_uuid": node_uuid.encode(), b"payload": json.dumps({"ts": ts, "device": "/dev/sda", "device_fingerprint": "fp-1", "temperature_c": 38}).encode()}),
            (b"1-6", {b"table": b"st_node_accelerator_process", b"node_uuid": node_uuid.encode(), b"payload": json.dumps({"ts": ts, "accelerator_id": "GPU-0", "pid": 123, "container_id": "host", "process_start_time_ns": 9999, "gpu_mem_used_bytes": 1024}).encode()}),
            (b"1-7", {b"table": b"st_plugin_metric", b"node_uuid": node_uuid.encode(), b"payload": json.dumps({"ts": ts, "plugin_id": "p1", "project_id": "proj1", "stream": "s1", "entity_id": "e1", "metric_name": "loss", "sequence": 1, "numeric_value": 0.125, "source": "node", "partition": 0}).encode()}),
        ]

        fake_redis = MagicMock()
        fake_redis.xreadgroup.return_value = [(b"sm:gateway:telemetry_fallback", entries)]
        consumer = TelemetryFallbackConsumer(redis_factory=lambda: fake_redis)

        with patch("src.apps.tdengine.degradation.is_tdengine_enabled", return_value=False):
            inserted = consumer.run_once(count=50, block_ms=10)
        self.assertEqual(inserted, 7)
        fake_redis.xack.assert_called_once_with(
            consumer.stream_key,
            consumer.group_name,
            b"1-1", b"1-2", b"1-3", b"1-4", b"1-5", b"1-6", b"1-7",
        )

        # 重放同一批次，应幂等成功不报错不翻倍
        fake_redis.xack.reset_mock()
        with patch("src.apps.tdengine.degradation.is_tdengine_enabled", return_value=False):
            consumer.run_once(count=50, block_ms=10)
        self.assertEqual(TelemetryNodeUsage.objects.filter(node_uuid=node_uuid, ts=ts).count(), 1)
        self.assertEqual(TelemetryCpuCoreUsage.objects.filter(node_uuid=node_uuid, ts=ts).count(), 1)
        self.assertEqual(TelemetryNetworkUsage.objects.filter(node_uuid=node_uuid, ts=ts).count(), 1)
        self.assertEqual(TelemetryAcceleratorUsage.objects.filter(node_uuid=node_uuid, ts=ts).count(), 1)
        self.assertEqual(TelemetryNodeDiskHealth.objects.filter(node_uuid=node_uuid, ts=ts).count(), 1)
        self.assertEqual(TelemetryAcceleratorProcess.objects.filter(node_uuid=node_uuid, ts=ts).count(), 1)
        self.assertEqual(TelemetryPluginMetric.objects.filter(plugin_id="p1", ts=ts).count(), 1)

    def test_telemetry_fallback_consumer_expands_gateway_batch_and_skips_poison_rows(self):
        """网关 ``{rows:[...]}`` 批次必须逐行落库，ts=0/空网卡的 poison 行不得写入。"""
        node_uuid = "fb-node-002"
        ts = 1_700_000_100_000
        batch_usage = {
            "table": "st_node_usage",
            "node_uuid": node_uuid,
            "rows": [
                {"ts": ts, "cpu_usage": 10, "memory_used": 100, "swap_used": 0,
                 "disk_io_read": 1, "disk_io_write": 2,
                 "loadavg_1m": 0.1, "loadavg_5m": 0.2, "loadavg_15m": 0.3},
                {"ts": ts + 1000, "cpu_usage": 20, "memory_used": 200, "swap_used": 0,
                 "disk_io_read": 1, "disk_io_write": 2,
                 "loadavg_1m": 0.1, "loadavg_5m": 0.2, "loadavg_15m": 0.3},
                {"ts": 0, "cpu_usage": 30},
            ],
        }
        batch_network = {
            "table": "st_node_network",
            "node_uuid": node_uuid,
            "rows": [
                {"ts": ts, "port_name": "eth0", "bytes_sent": 10, "bytes_recv": 20},
                {"ts": ts, "port_name": "", "bytes_sent": 30, "bytes_recv": 40},
            ],
        }
        entries = [
            (b"2-1", {
                b"table": b"st_node_usage",
                b"node_uuid": node_uuid.encode(),
                b"payload": json.dumps(batch_usage).encode(),
            }),
            (b"2-2", {
                b"table": b"st_node_network",
                b"node_uuid": node_uuid.encode(),
                b"payload": json.dumps(batch_network).encode(),
            }),
        ]

        fake_redis = MagicMock()
        fake_redis.xreadgroup.return_value = [(b"sm:gateway:telemetry_fallback", entries)]
        consumer = TelemetryFallbackConsumer(redis_factory=lambda: fake_redis)

        with patch("src.apps.tdengine.degradation.is_tdengine_enabled", return_value=False):
            inserted = consumer.run_once(count=50, block_ms=10)
        self.assertEqual(inserted, 3)
        self.assertEqual(
            TelemetryNodeUsage.objects.filter(node_uuid=node_uuid).count(),
            2,
        )
        self.assertFalse(
            TelemetryNodeUsage.objects.filter(node_uuid=node_uuid, ts=0).exists(),
        )
        self.assertEqual(
            TelemetryNetworkUsage.objects.filter(node_uuid=node_uuid, port_name="eth0").count(),
            1,
        )
        self.assertFalse(
            TelemetryNetworkUsage.objects.filter(node_uuid=node_uuid, port_name="").exists(),
        )
        fake_redis.xack.assert_called_once_with(
            consumer.stream_key,
            consumer.group_name,
            b"2-1", b"2-2",
        )
