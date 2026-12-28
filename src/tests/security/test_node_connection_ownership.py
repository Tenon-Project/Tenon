"""节点网关连接的 conn_epoch 所有权与过期离线隔离测试。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.models import Node_BaseInfo, Node_Event
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_offline
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class NodeGatewayConnectionOwnershipTests(BaseTestCase):
    """验证离线事件必须携带与当前连接匹配的 conn_epoch 才能生效。"""

    def test_stale_offline_event_with_older_epoch_preserves_online_state(self) -> None:
        """携带过期 epoch 的离线事件不得把新连接置为离线。"""
        node = self.create_node("ownership-node-1")
        node_uuid = str(node.uuid)
        base_info = Node_BaseInfo.objects.create(node=node, online=True)

        active_route = {
            "internal_grpc_addr": "10.0.0.10:9090",
            "conn_epoch": "epoch-new-2",
        }
        with (
            patch(
                "src.apps.node_manager.utils.node_cache.get_node_gateway_route",
                return_value=active_route,
            ),
            patch(
                "src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event",
            ) as pub_evt,
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_node_offline(node_uuid, {"conn_epoch": "epoch-old-1", "reason": "stale"})

        base_info.refresh_from_db()
        self.assertTrue(base_info.online)
        self.assertFalse(Node_Event.objects.filter(node=node, type="节点已断开").exists())
        pub_evt.assert_not_called()

    def test_offline_event_without_epoch_is_ignored_when_route_is_active(self) -> None:
        """路由仍活跃但事件缺少 epoch 时，离线处理被忽略。"""
        node = self.create_node("ownership-node-2")
        node_uuid = str(node.uuid)
        base_info = Node_BaseInfo.objects.create(node=node, online=True)

        with (
            patch(
                "src.apps.node_manager.utils.node_cache.get_node_gateway_route",
                return_value={"internal_grpc_addr": "10.0.0.10:9090", "conn_epoch": "epoch-2"},
            ),
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_node_offline(node_uuid, {"reason": "missing_epoch"})

        base_info.refresh_from_db()
        self.assertTrue(base_info.online)

    def test_matching_epoch_offline_event_marks_node_offline_and_cleans_up(self) -> None:
        """epoch 匹配时标记节点离线、落事件并发布 node.offline。"""
        node = self.create_node("ownership-node-3")
        node_uuid = str(node.uuid)
        base_info = Node_BaseInfo.objects.create(node=node, online=True)

        with (
            patch(
                "src.apps.node_manager.utils.node_cache.get_node_gateway_route",
                return_value={"internal_grpc_addr": "10.0.0.10:9090", "conn_epoch": "epoch-2"},
            ),
            patch(
                "src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event",
            ) as pub_evt,
            patch("src.apps.screen.utils.screenUtil.task_stop"),
            patch("src.apps.screen.utils.screenUtil.node_go_offline"),
            patch("src.apps.screen.utils.screenUtil.remove_alarming"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_node_offline(node_uuid, {"conn_epoch": "epoch-2", "reason": "eof"})

        base_info.refresh_from_db()
        self.assertFalse(base_info.online)
        self.assertTrue(Node_Event.objects.filter(node=node, type="节点已断开").exists())
        pub_evt.assert_called_once_with("node.offline", {"uuid": node_uuid, "name": node.name})
