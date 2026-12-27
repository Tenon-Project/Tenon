"""Go Gateway 离线事件 epoch 门控判定测试。

替代原 ``MultiChannelNodeConsumer.disconnect`` 门控测试：在 gRPC 网关架构下，
网关持有唯一连接代次 ``conn_epoch`` 并写入 ``sm:gw:route:<uuid>``；控制面消费
``node.offline`` 事件时按代次防错杀：
1. 路由表仍存在且缺少 ``conn_epoch`` -> 不清理（防止误杀活跃连接）。
2. 路由表存在且代次不匹配（已被新连接接管） -> 不清理。
3. 无活跃路由表 -> 执行离线清理。
4. 路由表代次匹配事件代次 -> 执行离线清理。
"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.models import Node_BaseInfo
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_offline
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class GatewayDisconnectGatingTests(BaseTestCase):
    """handle_node_offline 必须按 conn_epoch 防止误杀新连接。"""

    def _create_online_node(self, name: str):
        """创建一台在线节点。"""
        node = self.create_node(name=name)
        Node_BaseInfo.objects.update_or_create(node=node, defaults={"online": True})
        return node

    def test_active_route_missing_epoch_skips_cleanup(self) -> None:
        """验证路由存在但缺少 conn_epoch 时跳过清理（防误杀活跃连接）。"""
        node = self._create_online_node("gate-missing-epoch")
        route = {"internal_grpc_addr": "10.0.0.5:9091", "conn_epoch": "epoch-2"}
        with patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=route), \
                patch("src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event") as pub:
            handle_node_offline(str(node.uuid), {"node_uuid": str(node.uuid)})

        self.assertTrue(Node_BaseInfo.objects.get(node=node).online)
        pub.assert_not_called()

    def test_stale_epoch_with_newer_route_skips_cleanup(self) -> None:
        """验证事件代次旧于路由代次（已被新连接接管）时跳过清理。"""
        node = self._create_online_node("gate-stale-epoch")
        route = {"internal_grpc_addr": "10.0.0.5:9091", "conn_epoch": "epoch-2"}
        with patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=route), \
                patch("src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event") as pub:
            handle_node_offline(str(node.uuid), {"node_uuid": str(node.uuid), "conn_epoch": "epoch-1"})

        self.assertTrue(Node_BaseInfo.objects.get(node=node).online)
        pub.assert_not_called()

    def test_no_route_runs_offline_cleanup(self) -> None:
        """验证无活跃路由时执行离线清理并发布 node.offline。"""
        node = self._create_online_node("gate-no-route")
        with patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=None), \
                patch("src.apps.node_manager.utils.node_cache.delete_node_usage"), \
                patch("src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event") as pub:
            with self.captureOnCommitCallbacks(execute=True):
                handle_node_offline(str(node.uuid), {"node_uuid": str(node.uuid), "conn_epoch": "epoch-1"})

        self.assertFalse(Node_BaseInfo.objects.get(node=node).online)
        pub.assert_called_once()
        self.assertEqual(pub.call_args.args[0], "node.offline")

    def test_matching_epoch_runs_offline_cleanup(self) -> None:
        """验证路由代次匹配事件代次时执行离线清理。"""
        node = self._create_online_node("gate-matching-epoch")
        route = {"internal_grpc_addr": "10.0.0.5:9091", "conn_epoch": "epoch-2"}
        with patch("src.apps.node_manager.utils.node_cache.get_node_gateway_route", return_value=route), \
                patch("src.apps.node_manager.utils.node_cache.delete_node_usage"), \
                patch("src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event") as pub:
            with self.captureOnCommitCallbacks(execute=True):
                handle_node_offline(str(node.uuid), {"node_uuid": str(node.uuid), "conn_epoch": "epoch-2"})

        self.assertFalse(Node_BaseInfo.objects.get(node=node).online)
        pub.assert_called_once()
        self.assertEqual(pub.call_args.args[0], "node.offline")
