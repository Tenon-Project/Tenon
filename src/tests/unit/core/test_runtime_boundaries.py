"""运行时边界测试：约束 consumer 分发、AppConfig.ready 与 Channels 通道层的使用范围。"""
import inspect
import asyncio
import re
import unittest
from unittest.mock import AsyncMock, patch

from types import MappingProxyType

from src.tests.unit.core.django_bootstrap import bootstrap_django

bootstrap_django()


class RuntimeBoundaryTests(unittest.TestCase):
    """校验宿主运行时边界不被业务模块绕过。"""

    def test_node_to_panel_plugin_action_does_not_echo_handler_result(self):
        """节点上报是单向消息，处理结果不得作为无 action JSON 回写节点。"""
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer

        class Consumer(AsyncBaseConsumer):
            """仅实现连接回调的最小 consumer 子类。"""

            async def connect(self):
                """空连接回调。"""
                return None

            async def disconnect(self, _close_code):
                """空断开回调。"""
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
        """AppConfig.ready 不得访问数据库、写缓存或启动调度线程等副作用。"""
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
        """异步 consumer 基类必须用冻结的显式 action 映射分派，禁止反射查找。"""
        import Tenon.consumers.AsyncConsumer as async_consumer_module
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
        from src.apps.agent.consumer import AgentChatConsumer
        from src.apps.core.guard.consumer import GuardUserConsumer

        source = inspect.getsource(async_consumer_module.AsyncBaseConsumer)
        self.assertNotIn("action_handler", source)
        self.assertNotIn("__dict__", source)
        self.assertIsNone(re.search(r"(^|[^a-zA-Z])_actions([^a-zA-Z]|$)", source))
        self.assertIsInstance(AsyncBaseConsumer.actions, MappingProxyType)
        self.assertIsInstance(AgentChatConsumer.actions, MappingProxyType)
        self.assertIsInstance(GuardUserConsumer.actions, MappingProxyType)

    def test_node_business_apis_do_not_import_channels_layer(self):
        """节点业务模块不得直连 Channels 通道层，派发必须走 NodeCommandBus。"""
        import src.apps.node_manager.api.docker_manager as docker_manager
        import src.apps.node_manager.api.file_actions as file_actions
        import src.apps.node_manager.api.overview as overview
        import src.apps.node_manager.api.performance as performance
        import src.apps.node_manager.api.process_manager as process_manager
        import src.apps.node_manager.api.remote_desktop as remote_desktop
        import src.apps.node_manager.api.node_info as node_info
        import src.apps.node_manager.receivers as receivers
        import src.apps.node_manager.workers.gateway_events as gateway_events
        import src.apps.node_manager.workers.telemetry_fallback as telemetry_fallback

        business_modules = (
            docker_manager,
            file_actions,
            overview,
            performance,
            process_manager,
            remote_desktop,
            node_info,
            receivers,
            gateway_events,
            telemetry_fallback,
        )

        for module in business_modules:
            source = inspect.getsource(module)
            self.assertNotIn("get_channel_layer", source)
            self.assertNotIn(".group_send(", source)
            self.assertNotIn("CHANNEL_NODE_CLIENT", source)
            self.assertNotIn("CHANNEL_NODE_CONTROL", source)

    def test_channels_layer_usage_is_concentrated_in_core_adapter(self):
        """全仓扫描：通道层直调只能出现在 core 的 channels_adapter 中。"""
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
        """旧的节点 WebSocket 包装层与路由入口必须已被彻底移除。"""
        from pathlib import Path

        root = Path(__file__).resolve().parents[4]
        src_root = root / "src"
        self.assertFalse((src_root / "apps/node_manager/websocket/node_control.py").exists())
        self.assertFalse((src_root / "apps/node_manager/websocket/node_client.py").exists())
        self.assertFalse((src_root / "apps/node_manager/control").exists())
        self.assertFalse((src_root / "apps/node_manager/protocol").exists())
        self.assertFalse((src_root / "apps/node_manager/node_client/consumer.py").exists())
        self.assertFalse((src_root / "protocol-contract").exists())

        # Tenon 包留在仓库根（不在 src/ 下），路由文件按根目录定位。
        routing_source = (root / "Tenon/routing.py").read_text(encoding="utf-8")
        self.assertNotIn("src.apps.node_manager.control.consumer", routing_source)
        self.assertNotIn("src.apps.node_manager.node_client.consumer", routing_source)
        self.assertNotIn("ws/node/", routing_source)
