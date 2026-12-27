"""Gateway 节点离线事件清理行为契约测试。

验证 ``handle_node_offline`` 在收到来自 Go Gateway 的 ``node.offline`` 事件时：
1. 将节点标为离线并关闭未结束的 ``Node_Event``；
2. 广播 ``node.offline`` 插件域事件；
3. 单个后置清理步骤异常不影响其余步骤或事件广播。
"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_offline
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class NodeOfflineCleanupTests(BaseTestCase):
    """断连清理的行为契约。"""

    def _make_node(self, name: str) -> Node:
        """构造一个在线且带有进行中事件的节点。"""
        node = self.create_node(name=name)
        Node_BaseInfo.objects.update_or_create(node=node, defaults={"online": True})
        Node_Event.objects.create(node=node, type="CPU", level="Info", description="进行中事件")
        return node

    def test_offline_event_is_published_and_events_closed(self) -> None:
        """验证离线后节点被标记离线、进行中事件被关闭且广播 node.offline 插件事件。"""
        node = self._make_node("cleanup-node-a")
        with patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=None), \
                patch("src.apps.node_manager.utils.node_cache.delete_node_usage"), \
                patch("src.apps.plugin.core.event_bus.EventBus") as bus_cls:
            with self.captureOnCommitCallbacks(execute=True):
                handle_node_offline(str(node.uuid), {"node_uuid": str(node.uuid), "reason": "disconnect"})

        published = [call.args[0] for call in bus_cls.return_value.publish_sync.call_args_list]
        self.assertIn("node.offline", published)
        self.assertFalse(Node_BaseInfo.objects.get(node=node).online)
        self.assertEqual(Node_Event.objects.filter(node=node, end_time__isnull=True).count(), 0)

    def test_single_step_failure_does_not_skip_remaining_cleanup(self) -> None:
        """验证单个后置清理步骤异常不影响其余清理与事件广播。"""
        node = self._make_node("cleanup-node-b")
        with patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=None), \
                patch("src.apps.node_manager.utils.node_cache.delete_node_usage"), \
                patch("src.apps.node_manager.services.system_operations.NodeSystemOperationService.mark_node_offline", side_effect=RuntimeError("boom")), \
                patch("src.apps.plugin.core.event_bus.EventBus") as bus_cls:
            with self.captureOnCommitCallbacks(execute=True):
                handle_node_offline(str(node.uuid), {"node_uuid": str(node.uuid)})

        published = [call.args[0] for call in bus_cls.return_value.publish_sync.call_args_list]
        self.assertIn("node.offline", published)
        self.assertFalse(Node_BaseInfo.objects.get(node=node).online)
        self.assertEqual(Node_Event.objects.filter(node=node, end_time__isnull=True).count(), 0)

    def test_publish_failure_does_not_skip_remaining_cleanup(self) -> None:
        """验证事件总线发布失败不影响离线标记与事件关闭。"""
        node = self._make_node("cleanup-node-c")
        with patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=None), \
                patch("src.apps.node_manager.utils.node_cache.delete_node_usage"), \
                patch("src.apps.plugin.core.event_bus.EventBus") as bus_cls:
            bus_cls.return_value.publish_sync.side_effect = RuntimeError("event bus down")
            with self.captureOnCommitCallbacks(execute=True):
                handle_node_offline(str(node.uuid), {"node_uuid": str(node.uuid)})

        self.assertFalse(Node_BaseInfo.objects.get(node=node).online)
        self.assertEqual(Node_Event.objects.filter(node=node, end_time__isnull=True).count(), 0)
