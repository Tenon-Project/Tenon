"""WebSocket action 测试"""
import pytest
from django.test import TestCase

from src.apps.node_manager.protocol import (
    get_action, needs_signature, get_all_actions, export_action_specs,
    SecurityLevel, Direction,
    TERMINAL_CREATE_SESSION, NODE_HEARTBEAT, EXECUTE_RUN_SHELL,
    NODE_CLOSE, FILE_MANAGER_LIST, PROCESS_LIST_KILL,
)


@pytest.mark.integration
class NodeControlActionsTest(TestCase):
    """WebSocket action 协议注册表测试"""

    @pytest.mark.django_db
    def test_terminal_login_dispatches(self):
        """terminal:login 正确注册"""
        spec = get_action(TERMINAL_CREATE_SESSION)
        self.assertIsNotNone(spec)
        self.assertEqual(spec.name, TERMINAL_CREATE_SESSION)
        self.assertEqual(spec.security, SecurityLevel.SIGNED)
        self.assertEqual(spec.direction, Direction.SERVER_TO_NODE)

    @pytest.mark.django_db
    def test_heartbeat_does_not_need_signature(self):
        """心跳动作不需要签名"""
        self.assertFalse(needs_signature(NODE_HEARTBEAT))
        spec = get_action(NODE_HEARTBEAT)
        self.assertEqual(spec.security, SecurityLevel.CHANNEL_AUTH)

    @pytest.mark.django_db
    def test_heartbeat_has_node_client_handler(self):
        """协议注册的节点心跳必须有 Panel 端 handler，避免运行时刷 Invalid action。"""
        from src.apps.node_manager.node_client import runtime
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS

        self.assertIs(WEBSOCKET_ACTIONS[NODE_HEARTBEAT], runtime.handle_heartbeat)
        self.assertIs(node_client.actions[NODE_HEARTBEAT], runtime.handle_heartbeat)

    @pytest.mark.django_db
    def test_shell_execute_needs_signature(self):
        """shell 执行需要签名"""
        self.assertTrue(needs_signature(EXECUTE_RUN_SHELL))
        spec = get_action(EXECUTE_RUN_SHELL)
        self.assertEqual(spec.security, SecurityLevel.SIGNED)

    @pytest.mark.django_db
    def test_critical_actions_all_need_signature(self):
        """所有 SIGNED 级别动作都在 needs_signature 返回 True"""
        all_actions = get_all_actions()
        signed_actions = [name for name, spec in all_actions.items() if spec.security == SecurityLevel.SIGNED]
        for action_name in signed_actions:
            self.assertTrue(
                needs_signature(action_name),
                f"Action {action_name} is SIGNED but needs_signature returned False"
            )

    @pytest.mark.django_db
    def test_export_action_specs_returns_public_protocol(self):
        """导出的 action specs 包含正确的字段"""
        specs = export_action_specs()
        runtime_actions = get_all_actions()
        self.assertIsInstance(specs, list)
        self.assertGreater(len(specs), 0)
        for spec in specs:
            self.assertIn("action", spec)
            self.assertIn("direction", spec)
            self.assertIn("critical", spec)
            self.assertIn("protocol_version", spec)
            self.assertEqual(spec["protocol_version"], runtime_actions[spec["action"]].protocol_version)
