"""Go Gateway 终端会话事件与审计持久化单测。"""
from __future__ import annotations

import uuid

from django.test import override_settings

from src.apps.audit.models import Audit
from src.apps.node_manager.models import Node_Event, Node_TerminalRecord
from src.apps.node_manager.workers.gateway_terminal_handlers import (
    handle_terminal_command_blocked,
    handle_terminal_session_closed,
    handle_terminal_session_created,
)
from src.apps.plugin.core.event_bus import EventBus
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalSessionEventRegistryTests(BaseTestCase):
    def tearDown(self):
        EventBus()._subscribers.clear()
        super().tearDown()

    def test_created_and_closed_events_are_idempotent(self) -> None:
        node = self.create_node("term-rec-node")
        session_id = str(uuid.uuid4())
        events: list[tuple[str, dict]] = []
        EventBus().subscribe("terminal.session_created", "cap", lambda e: events.append((e.name, dict(e.data))))
        EventBus().subscribe("terminal.session_closed", "cap", lambda e: events.append((e.name, dict(e.data))))

        handle_terminal_session_created(
            str(node.uuid),
            {"session_id": session_id, "user_id": self.admin_user.id, "client_ip": "10.0.0.1:54321"},
        )
        rec = Node_TerminalRecord.objects.get(session_id=session_id)
        self.assertEqual(rec.user_ip_address, "10.0.0.1")

        # 重复建立/结束事件均保持幂等
        handle_terminal_session_created(
            str(node.uuid),
            {"session_id": session_id, "user_id": self.admin_user.id, "client_ip": "10.0.0.1:54321"},
        )
        self.assertEqual(Node_TerminalRecord.objects.filter(session_id=session_id).count(), 1)
        payload = {"session_id": session_id, "user_id": self.admin_user.id, "reason": "eof", "duration_seconds": 12}
        with self.captureOnCommitCallbacks(execute=True):
            handle_terminal_session_closed(str(node.uuid), payload)

        self.assertTrue(
            Audit.objects.filter(
                action_id="node_manager.terminal_session_closed",
                content__contains=session_id,
            ).exists()
        )
        self.assertEqual([e[0] for e in events], ["terminal.session_created", "terminal.session_created", "terminal.session_closed"])

    def test_command_blocked_records_node_event_and_audit(self) -> None:
        node = self.create_node("term-block-node")
        session_id = str(uuid.uuid4())

        with self.captureOnCommitCallbacks(execute=True):
            handle_terminal_command_blocked(
                str(node.uuid),
                {"session_id": session_id, "user_id": self.admin_user.id, "pattern": "rm -rf /", "username": "admin"},
            )

        self.assertTrue(Node_Event.objects.filter(node=node, type="终端高危命令拦截").exists())
        self.assertTrue(Audit.objects.filter(action_id="node_manager.terminal_command_blocked").exists())
