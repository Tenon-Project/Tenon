import inspect
import asyncio
import re
import unittest
from unittest.mock import AsyncMock, patch

from types import MappingProxyType

from src.tests.unit.core.django_bootstrap import bootstrap_django

bootstrap_django()


class RuntimeBoundaryTests(unittest.TestCase):
    def test_node_to_panel_plugin_action_does_not_echo_handler_result(self):
        """节点上报是单向消息，处理结果不得作为无 action JSON 回写节点。"""
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer

        class Consumer(AsyncBaseConsumer):
            async def connect(self):
                return None

            async def disconnect(self, _close_code):
                return None

        consumer = Consumer()
        consumer.send = AsyncMock()
        with patch(
            "src.apps.plugin.core.manager.plugin_manager.handle_plugin_action",
            new=AsyncMock(return_value={"request_id": "req-1", "size_bytes": 8}),
        ):
            asyncio.run(consumer._dispatch_plugin_action("plugin:sample:output", {"bytes_b64": "YQ=="}))

        consumer.send.assert_not_awaited()

    def test_app_ready_methods_do_not_start_runtime_side_effects(self):
        from src.apps.node_manager.apps import NodeManagerConfig
        from src.apps.tdengine.apps import TdengineConfig

        for config_class in (NodeManagerConfig, TdengineConfig):
            source = inspect.getsource(config_class.ready)
            forbidden = (
                ".objects.",
                "cache.",
                "BackgroundScheduler",
                "ThreadPoolExecutor",
                "tasks()",
                "health_check",
                "ensure_database",
                "ensure_stables",
            )
            for token in forbidden:
                self.assertNotIn(token, source, f"{config_class.__name__}.ready contains {token}")

    def test_async_consumer_uses_explicit_action_maps(self):
        import Tenon.consumers.AsyncConsumer as async_consumer_module
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.control.consumer import node_control

        source = inspect.getsource(async_consumer_module.AsyncBaseConsumer)
        self.assertNotIn("action_handler", source)
        self.assertNotIn("__dict__", source)
        self.assertIsNone(re.search(r"(^|[^a-zA-Z])_actions([^a-zA-Z]|$)", source))
        self.assertIsInstance(AsyncBaseConsumer.actions, MappingProxyType)
        self.assertIsInstance(node_control.actions, MappingProxyType)
        self.assertIsInstance(node_client.actions, MappingProxyType)
        self.assertIn("docker:request", node_control.actions)
        self.assertIn("node:upload_running_data", node_client.actions)

    def test_node_business_apis_do_not_import_channels_layer(self):
        import src.apps.node_manager.api.docker_manager as docker_manager
        import src.apps.node_manager.api.remote_desktop as remote_desktop
        import src.apps.node_manager.api.node_info as node_info
        import src.apps.node_manager.receivers as receivers
        import src.apps.node_manager.services.docker_bridge as docker_bridge
        import src.apps.node_manager.services.file_manager_bridge as file_manager_bridge
        import src.apps.node_manager.services.terminal_bridge as terminal_bridge
        import src.apps.node_manager.control.consumer as node_control
        import src.apps.node_manager.node_client.consumer as node_client

        business_modules = (
            docker_manager,
            remote_desktop,
            node_info,
            receivers,
            docker_bridge,
            file_manager_bridge,
            terminal_bridge,
        )
        consumer_modules = (node_control, node_client)

        for module in business_modules:
            source = inspect.getsource(module)
            self.assertNotIn("get_channel_layer", source)
            self.assertNotIn(".group_send(", source)
            self.assertNotIn("CHANNEL_NODE_CLIENT", source)
            self.assertNotIn("CHANNEL_NODE_CONTROL", source)

        for module in consumer_modules:
            source = inspect.getsource(module)
            self.assertNotIn("get_channel_layer", source)
            self.assertNotIn(".group_send(", source)
            self.assertNotIn("channel_layer.send(", source)

    def test_channels_layer_usage_is_concentrated_in_core_adapter(self):
        from pathlib import Path

        # 本文件在 src/tests/unit/core/：parents[3] = 仓库根，src_root = 源码包。
        root = Path(__file__).resolve().parents[4]
        src_root = root / "src"
        allowed = {
            src_root / "apps/core/realtime/channels_adapter.py",
        }
        offenders = []
        for path in (src_root / "apps").rglob("*.py"):
            if "__pycache__" in path.parts or path in allowed:
                continue
            source = path.read_text(encoding="utf-8")
            if "get_channel_layer" in source or ".group_send(" in source or "channel_layer.send(" in source:
                offenders.append(path.relative_to(root).as_posix())

        self.assertEqual(offenders, [])

    def test_node_websocket_legacy_wrappers_are_removed(self):
        from pathlib import Path

        root = Path(__file__).resolve().parents[4]
        src_root = root / "src"
        self.assertFalse((src_root / "apps/node_manager/websocket/node_control.py").exists())
        self.assertFalse((src_root / "apps/node_manager/websocket/node_client.py").exists())

        # Tenon 包留在仓库根（不在 src/ 下），路由文件按根目录定位。
        routing_source = (root / "Tenon/routing.py").read_text(encoding="utf-8")
        self.assertIn("src.apps.node_manager.control.consumer", routing_source)
        self.assertIn("src.apps.node_manager.node_client.consumer", routing_source)
        self.assertNotIn("src.apps.node_manager.websocket.node_control", routing_source)
        self.assertNotIn("src.apps.node_manager.websocket.node_client", routing_source)
