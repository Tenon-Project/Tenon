"""gRPC & Gateway 事件契约测试（替代旧 WS action 测试）。"""
from __future__ import annotations

from types import MappingProxyType

from django.test import TestCase

from src.apps.node_manager.workers.gateway_events import GATEWAY_EVENT_HANDLERS
from src.gen.tenon_proto.method_policy import METHOD_POLICIES


class NodeControlActionsTest(TestCase):
    """节点控制 gRPC 安全策略与网关事件注册表契约测试。"""

    def test_terminal_and_command_rpcs_are_signed_critical(self) -> None:
        """终端与命令类 gRPC 方法必须全部标记 critical（强制签名）。"""
        for method in (
            "/tenon.node.v1.CommandExecutionService/RunShell",
            "/tenon.node.v1.CommandExecutionService/AbortShell",
            "/tenon.node.v1.CommandExecutionService/ExecShellSingle",
            "/tenon.node.v1.FileService/Delete",
            "/tenon.node.v1.ProcessService/KillProcess",
        ):
            policy = METHOD_POLICIES[method]
            self.assertTrue(policy.critical, f"{method} 必须启用关键动作签名")

    def test_gateway_event_registry_is_frozen_and_complete(self) -> None:
        """网关事件注册表不可变且覆盖全部关键事件名。"""
        self.assertIsInstance(GATEWAY_EVENT_HANDLERS, MappingProxyType)
        for event_name in (
            "node.online",
            "node.offline",
            "node.inventory_reported",
            "node.alarm.transition",
            "terminal.session_created",
            "terminal.session_closed",
            "terminal.command_blocked",
            "node.async_event",
        ):
            self.assertIn(event_name, GATEWAY_EVENT_HANDLERS)
            self.assertTrue(callable(GATEWAY_EVENT_HANDLERS[event_name]))
