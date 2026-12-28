"""终端会话生命周期事件集成测试（经 GatewayEvents 消费端更新记录与审计）。"""
from __future__ import annotations

import uuid
from unittest.mock import patch

from django.test import override_settings

from src.apps.audit.models import Audit
from src.apps.node_manager.models import Node_TerminalRecord
from src.apps.node_manager.workers.gateway_events import GATEWAY_EVENT_HANDLERS
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalMultiChannelSessionIntegrationTests(BaseTestCase):
    """终端会话创建/关闭事件的记录持久化与归档入队回归。"""

    def test_gateway_terminal_session_lifecycle_events_persist_records(self) -> None:
        """会话创建落终端记录，关闭触发归档入队并写审计。"""
        node = self.create_node("term-multi-gw")
        session_id = str(uuid.uuid4())

        GATEWAY_EVENT_HANDLERS["terminal.session_created"](
            str(node.uuid),
            {"session_id": session_id, "user_id": self.admin_user.id, "client_ip": "10.0.0.8:1234"},
        )
        self.assertTrue(Node_TerminalRecord.objects.filter(session_id=session_id).exists())

        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue, \
                self.captureOnCommitCallbacks(execute=True):
            GATEWAY_EVENT_HANDLERS["terminal.session_closed"](
                str(node.uuid),
                {"session_id": session_id, "user_id": self.admin_user.id, "reason": "client_close", "duration_seconds": 5},
            )

        enqueue.assert_called_once()
        self.assertEqual(enqueue.call_args.kwargs["task_type"], "node_manager.terminal_record.archive")
        self.assertEqual(
            enqueue.call_args.kwargs["idempotency_key"],
            f"terminal-record-archive:{node.uuid}:{session_id}",
        )
        self.assertTrue(
            Audit.objects.filter(action_id="node_manager.terminal_session_closed", content__contains=session_id).exists()
        )
