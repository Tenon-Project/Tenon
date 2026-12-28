"""终端网关事件处理器会话与节点隔离安全测试。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.audit.models import Audit
from src.apps.node_manager.models import Node_Event, Node_TerminalRecord
from src.apps.node_manager.workers.gateway_terminal_handlers import (
    handle_terminal_command_blocked,
    handle_terminal_session_closed,
    handle_terminal_session_created,
)
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalStreamSessionIsolationSecurityTests(BaseTestCase):
    """终端网关事件处理器的会话归属与节点隔离测试集。"""

    def test_session_created_ignores_unknown_node_or_missing_identity(self) -> None:
        """节点不存在或缺少用户身份时不得落库终端记录。"""
        handle_terminal_session_created("00000000-0000-0000-0000-000000000000", {
            "session_id": "sess-orphan",
            "user_id": self.admin_user.id,
        })
        handle_terminal_session_created("00000000-0000-0000-0000-000000000000", {
            "session_id": "sess-no-user",
        })
        self.assertEqual(Node_TerminalRecord.objects.filter(session_id__startswith="sess-").count(), 0)

    def test_terminal_events_remain_scoped_to_their_own_node_and_session(self) -> None:
        """终端事件与审计必须严格限定在所属节点和会话范围内。"""
        node_a = self.create_node("term-scope-a")
        node_b = self.create_node("term-scope-b")

        with (
            patch("src.apps.node_manager.workers.gateway_terminal_handlers._publish_plugin_event"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_terminal_session_created(str(node_a.uuid), {
                "session_id": "sess-a",
                "user_id": self.admin_user.id,
                "client_ip": "10.1.2.3:50000",
            })
            handle_terminal_command_blocked(str(node_a.uuid), {
                "session_id": "sess-a",
                "user_id": self.admin_user.id,
                "pattern": "rm -rf /",
                "username": "admin",
            })
            handle_terminal_session_closed(str(node_a.uuid), {
                "session_id": "sess-a",
                "user_id": self.admin_user.id,
                "cast_path": "/tmp/a.cast",
                "duration_seconds": 12,
                "reason": "client_closed",
            })

        self.assertEqual(Node_TerminalRecord.objects.filter(node=node_a, session_id="sess-a").count(), 1)
        self.assertEqual(Node_TerminalRecord.objects.filter(node=node_b).count(), 0)
        self.assertEqual(Node_Event.objects.filter(node=node_a, type="终端高危命令拦截").count(), 1)
        self.assertEqual(Node_Event.objects.filter(node=node_b).count(), 0)
        blocked_audit = Audit.objects.filter(action_id="node_manager.terminal_command_blocked").first()
        closed_audit = Audit.objects.filter(action_id="node_manager.terminal_session_closed").first()
        self.assertIsNotNone(blocked_audit)
        self.assertIsNotNone(closed_audit)
        self.assertIn("sess-a", closed_audit.content)
        self.assertEqual(str(closed_audit.node_snapshot.get("uuid")), str(node_a.uuid))
