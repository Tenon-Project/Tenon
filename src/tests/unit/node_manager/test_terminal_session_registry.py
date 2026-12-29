"""Go Gateway 终端会话事件与审计持久化单测。"""
from __future__ import annotations

import json
import uuid
from unittest.mock import Mock, patch

from django.test import override_settings
from django.utils import timezone

from src.apps.audit.models import Audit
from src.apps.node_manager.models import Node_Event, Node_TerminalRecord
from src.apps.node_manager.workers.gateway_events import GatewayEventsConsumer
from src.apps.node_manager.workers.gateway_terminal_handlers import (
    handle_terminal_command_blocked,
    handle_terminal_session_closed,
    handle_terminal_session_created,
)
from src.apps.plugin.core.event_bus import EventBus, EventDeliveryError
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalSessionEventRegistryTests(BaseTestCase):
    """终端会话创建/关闭事件的注册、重试与审计持久化测试。"""

    def tearDown(self):
        """清空事件总线订阅者，避免测试间相互干扰。"""
        EventBus()._subscribers.clear()
        super().tearDown()

    def test_terminal_close_replay_reuses_archive_idempotency_key(self) -> None:
        """关闭事件重放复用同一幂等归档键，审计只写一次。"""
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

        # 重复关闭事件会重复排入同一幂等归档任务
        handle_terminal_session_created(
            str(node.uuid),
            {"session_id": session_id, "user_id": self.admin_user.id, "client_ip": "10.0.0.1:54321"},
        )
        self.assertEqual(Node_TerminalRecord.objects.filter(session_id=session_id).count(), 1)
        payload = {"session_id": session_id, "user_id": self.admin_user.id, "reason": "eof", "duration_seconds": 12}
        with (
            patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue,
            self.captureOnCommitCallbacks(execute=True),
        ):
            handle_terminal_session_closed(str(node.uuid), payload)
            handle_terminal_session_closed(str(node.uuid), payload)

        self.assertEqual(enqueue.call_count, 2)
        self.assertEqual(enqueue.call_args.kwargs["task_type"], "node_manager.terminal_record.archive")
        self.assertEqual(
            enqueue.call_args.kwargs["idempotency_key"],
            f"terminal-record-archive:{node.uuid}:{session_id}",
        )

        self.assertEqual(
            Audit.objects.filter(
                action_id="node_manager.terminal_session_closed",
                content__contains=session_id,
            ).count(),
            1,
        )
        self.assertEqual(
            [e[0] for e in events],
            [
                "terminal.session_created",
                "terminal.session_created",
                "terminal.session_closed",
            ],
        )
        self.assertEqual(
            events[-1][1]["event_id"],
            f"terminal-session-closed:{node.uuid}:{session_id}",
        )

    def test_terminal_close_retries_when_plugin_delivery_fails(self) -> None:
        """插件投递失败后关闭事件可重试成功，派发标记与审计补齐。"""
        node = self.create_node("term-retry-node")
        session_id = str(uuid.uuid4())
        payload = {"session_id": session_id, "user_id": self.admin_user.id}
        attempts = 0
        delivered: list[str] = []

        def receive_close(event) -> None:
            """首次投递抛错、重试成功后记录事件名。"""
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise RuntimeError("temporary plugin failure")
            delivered.append(event.name)

        EventBus().subscribe("terminal.session_closed", "cap", receive_close)
        with (
            patch("src.apps.workers.task_queue.TaskQueue.enqueue"),
            self.captureOnCommitCallbacks(execute=True),
        ):
            with self.assertRaises(EventDeliveryError):
                handle_terminal_session_closed(str(node.uuid), payload)

            record = Node_TerminalRecord.objects.get(session_id=session_id)
            self.assertIsNone(record.close_event_dispatch_claimed_at)
            self.assertIsNone(record.close_event_dispatched_at)

            handle_terminal_session_closed(str(node.uuid), payload)

        record.refresh_from_db()
        self.assertIsNotNone(record.close_event_dispatched_at)
        self.assertIsNotNone(record.close_audit_written_at)
        self.assertEqual(delivered, ["terminal.session_closed"])
        self.assertEqual(
            Audit.objects.filter(
                action_id="node_manager.terminal_session_closed",
                content__contains=session_id,
            ).count(),
            1,
        )

    def test_terminal_close_with_active_claim_is_not_acknowledged(self) -> None:
        """存在进行中派发声明的关闭条目不 ACK，等待重试。"""
        node = self.create_node("term-active-claim-node")
        session_id = str(uuid.uuid4())
        Node_TerminalRecord.objects.create(
            user=self.admin_user,
            node=node,
            session_id=session_id,
            close_event_dispatch_claimed_at=timezone.now(),
        )
        client = Mock()
        consumer = GatewayEventsConsumer()
        fields = {
            "event_type": "terminal.session_closed",
            "node_uuid": str(node.uuid),
            "payload": json.dumps({"session_id": session_id, "user_id": self.admin_user.id}),
        }

        with patch("src.apps.workers.task_queue.TaskQueue.enqueue"):
            with self.assertRaisesRegex(RuntimeError, "仍在处理中"):
                consumer.process_entry("1-0", fields, client=client)

        client.xack.assert_not_called()

    def test_command_blocked_records_node_event_and_audit(self) -> None:
        """高危命令拦截记录节点事件与审计日志。"""
        node = self.create_node("term-block-node")
        session_id = str(uuid.uuid4())

        with self.captureOnCommitCallbacks(execute=True):
            handle_terminal_command_blocked(
                str(node.uuid),
                {"session_id": session_id, "user_id": self.admin_user.id, "pattern": "rm -rf /", "username": "admin"},
            )

        self.assertTrue(Node_Event.objects.filter(node=node, type="终端高危命令拦截").exists())
        self.assertTrue(Audit.objects.filter(action_id="node_manager.terminal_command_blocked").exists())
