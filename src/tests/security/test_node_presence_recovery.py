"""网关事件消费者与节点在线状态/路由恢复安全边界测试。"""
from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

from django.test import override_settings

from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.utils.node_cache import is_node_gateway_online
from src.apps.node_manager.workers.gateway_events import GatewayEventsConsumer
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_online
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class NodeGatewayPresenceRecoveryTests(BaseTestCase):
    """验证网关事件流失败重试不确认、不泄密，且在线状态可恢复。"""

    def test_failed_quarantine_keeps_pending_and_does_not_log_payload(self) -> None:
        """隔离失败时条目保持待处理、不确认，且日志不含原始 payload。"""
        client = MagicMock()
        client.xautoclaim.return_value = ("0-0", [(b"1-0", {b"payload": b"private-data"})])
        client.eval.side_effect = RuntimeError("private-data")
        consumer = GatewayEventsConsumer()
        with patch.object(consumer, "process_entry", side_effect=ValueError("private-data")), patch(
            "src.apps.node_manager.workers.gateway_events.Log",
        ) as log:
            consumer._reclaim_stale(client, count=1)
        client.eval.assert_called_once()
        client.xack.assert_not_called()
        self.assertNotIn("private-data", str(log.mock_calls))

    def test_failed_event_processing_does_not_xack_and_recovers_on_retry(self) -> None:
        """事件处理失败时不 xack，重试成功后才确认该条目。"""
        fake_redis = MagicMock()
        entry = (
            b"1700000000000-0",
            {
                b"event_type": b"node.online",
                b"node_uuid": b"node-retry-1",
                b"payload": json.dumps({"remote_addr": "10.0.0.5:443"}).encode("utf-8"),
            },
        )
        fake_redis.xreadgroup.return_value = [(b"sm:gateway:events", [entry])]
        consumer = GatewayEventsConsumer(redis_factory=lambda: fake_redis)

        from src.apps.node_manager.workers import gateway_events as gateway_events_module

        with patch.object(
            gateway_events_module,
            "GATEWAY_EVENT_HANDLERS",
            {
                **gateway_events_module.GATEWAY_EVENT_HANDLERS,
                "node.online": MagicMock(side_effect=[RuntimeError("db temporary error"), None]),
            },
        ):
            first = consumer.run_once(count=10, block_ms=10)
            self.assertEqual(first, 0)
            fake_redis.xack.assert_not_called()

            second = consumer.run_once(count=10, block_ms=10)
            self.assertEqual(second, 1)
            fake_redis.xack.assert_called_once_with(
                consumer.stream_key, consumer.group_name, b"1700000000000-0"
            )

    def test_node_online_restores_status_and_syncs_plugins(self) -> None:
        """节点上线时恢复在线状态并同步启用与禁用插件。"""
        node = self.create_node("presence-recovery-node")
        node_uuid = str(node.uuid)
        base_info = Node_BaseInfo.objects.create(node=node, online=False)

        with (
            patch("src.apps.screen.utils.screenUtil.node_go_online"),
            patch("src.apps.plugin.core.manager.plugin_manager.sync_enabled_node_plugins_for_node") as sync_on,
            patch("src.apps.plugin.core.manager.plugin_manager.sync_disabled_plugins_for_node") as sync_off,
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_node_online(node_uuid, {"remote_addr": "10.0.0.8:5000"})

        base_info.refresh_from_db()
        self.assertTrue(base_info.online)
        sync_on.assert_called_once_with(node_uuid)
        sync_off.assert_called_once_with(node_uuid)

    def test_is_node_gateway_online_uses_route_or_persisted_fallback(self) -> None:
        """在线判定优先看网关路由，路由缺失时回退持久化状态。"""
        node = self.create_node("route-fallback-node")
        node_uuid = str(node.uuid)
        Node_BaseInfo.objects.create(node=node, online=True)

        with patch(
            "src.apps.node_manager.utils.node_cache.get_node_gateway_route",
            return_value={"internal_grpc_addr": "10.0.0.9:9090"},
        ):
            self.assertTrue(is_node_gateway_online(node_uuid))

        with patch(
            "src.apps.node_manager.utils.node_cache.get_node_gateway_route",
            return_value=None,
        ):
            self.assertTrue(is_node_gateway_online(node_uuid))
            self.assertFalse(is_node_gateway_online(node_uuid, persisted_online=False))
