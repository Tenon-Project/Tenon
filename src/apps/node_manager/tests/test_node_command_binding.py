"""节点 RPC 与 Worker 声明式冻结注册表契约测试。

确认所有新 RPC 与事件/任务分发均采用不可变 ``MappingProxyType`` 与类型化
装饰器/注册器（无 ``getattr`` / ``hasattr`` 运行时扫描与字符串通道分派）。
"""
from __future__ import annotations

from types import MappingProxyType
import unittest

from src.apps.node_manager.rpc.docker import DOCKER_OPERATIONS
from src.apps.node_manager.rpc.files import FILE_OPERATIONS
from src.apps.node_manager.rpc.registry import OperationRegistry
from src.apps.node_manager.rpc.system_management import USER_MUTATION_OPERATIONS
from src.apps.node_manager.workers.gateway_async_handlers import ASYNC_PAYLOAD_HANDLERS
from src.apps.node_manager.workers.gateway_events import GATEWAY_EVENT_HANDLERS
from src.apps.node_manager.workers.telemetry_fallback import FALLBACK_TABLE_HANDLERS


class NodeRpcAndWorkerRegistryTests(unittest.TestCase):
    """验证节点 RPC 与 Worker 注册表均为不可变 MappingProxyType 且完备。"""

    def test_all_registries_are_frozen_mapping_proxies(self) -> None:
        """六个注册表均为不可变 MappingProxyType 且非空。"""
        for reg in (
            DOCKER_OPERATIONS,
            FILE_OPERATIONS,
            USER_MUTATION_OPERATIONS,
            GATEWAY_EVENT_HANDLERS,
            ASYNC_PAYLOAD_HANDLERS,
            FALLBACK_TABLE_HANDLERS,
        ):
            self.assertIsInstance(reg, MappingProxyType)
            self.assertGreater(len(reg), 0)

    def test_duplicate_operation_registration_raises(self) -> None:
        """同一操作重复注册必须抛出 ValueError。"""
        registry = OperationRegistry("test")

        @registry.register(("res", "op"), permission="node.write", write=True)
        def _first(_payload):
            """首次注册的占位 handler。"""
            return {}

        with self.assertRaises(ValueError):
            @registry.register(("res", "op"), permission="node.write", write=True)
            def _dup(_payload):
                """重复注册的占位 handler，用于触发冲突。"""
                return {}

    def test_gateway_event_and_async_handlers_cover_expected_events(self) -> None:
        """网关事件与异步子类型 handler 覆盖所有预期条目且可调用。"""
        for evt in (
            "node.online",
            "node.offline",
            "node.inventory_reported",
            "node.alarm.transition",
            "terminal.session_created",
            "terminal.session_closed",
            "terminal.command_blocked",
            "node.async_event",
        ):
            self.assertIn(evt, GATEWAY_EVENT_HANDLERS)
            self.assertTrue(callable(GATEWAY_EVENT_HANDLERS[evt]))

        for subtype in (
            "system_maintenance_progress",
            "system_maintenance_result",
            "upgrade_status",
            "deploy_bundle_progress",
            "deploy_bundle_complete",
            "file_download_result",
            "task_process",
            "shell_single_output",
            "shell_single_completed",
            "plugin_node_action",
        ):
            self.assertIn(subtype, ASYNC_PAYLOAD_HANDLERS)
            self.assertTrue(callable(ASYNC_PAYLOAD_HANDLERS[subtype]))
