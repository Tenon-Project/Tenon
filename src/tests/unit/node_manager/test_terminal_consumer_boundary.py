from __future__ import annotations

import asyncio
import threading
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from channels.exceptions import StopConsumer
from django.test import SimpleTestCase

from src.apps.core.contracts.node_commands import NodeChannelMessage, NodeCommandResult
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.control import terminal_consumer
from src.apps.node_manager.control import terminal as terminal_control_service
from src.apps.node_manager.control.consumer import node_control
from src.apps.node_manager.control.terminal_consumer import terminal_control
from src.apps.performance.enforcer import BackpressureEnforcer


class TerminalConsumerDispatchBoundaryTests(SimpleTestCase):
    def test_continuous_terminal_input_releases_fire_and_forget_permits(self):
        for consumer_type in (node_control, terminal_control):
            with self.subTest(consumer=consumer_type.__name__):
                consumer = consumer_type()
                consumer._node_control__node_uuid = uuid.uuid4()
                consumer._node_control__connect_terminal_flag = True
                consumer.channel_name = "specific.terminal-browser"
                consumer.send_action = AsyncMock()
                consumer.has_permission = AsyncMock(return_value=True)
                pending = 0
                maximum_pending = 0
                event_loop_thread = threading.get_ident()
                decrement_threads = []

                def try_acquire(_node_uuid):
                    nonlocal pending, maximum_pending
                    if pending >= 64:
                        return False
                    pending += 1
                    maximum_pending = max(maximum_pending, pending)
                    return True

                def decrement(_node_uuid):
                    nonlocal pending
                    decrement_threads.append(threading.get_ident())
                    pending = max(0, pending - 1)

                async def scenario():
                    with patch.object(
                        BackpressureEnforcer,
                        "try_acquire",
                        side_effect=try_acquire,
                    ), patch.object(
                        BackpressureEnforcer,
                        "decrement_pending",
                        side_effect=decrement,
                    ), patch.object(
                        default_node_command_bus._adapter,
                        "send_to_node",
                        new=AsyncMock(),
                    ) as send_to_node:
                        for _index in range(128):
                            await terminal_control_service.terminal_input(consumer, "x")
                    return send_to_node

                send_to_node = asyncio.run(scenario())

                self.assertEqual(send_to_node.await_count, 128)
                self.assertEqual(consumer.has_permission.await_count, 128)
                self.assertEqual(
                    {call.args[0] for call in consumer.has_permission.await_args_list},
                    {"node.terminal.connect"},
                )
                self.assertEqual(pending, 0)
                self.assertEqual(maximum_pending, 1)
                self.assertTrue(decrement_threads)
                self.assertNotIn(event_loop_thread, decrement_threads)
                consumer.send_action.assert_not_awaited()

    def test_backpressure_rejection_is_reported_to_terminal_client(self):
        consumer = terminal_control()
        consumer._node_control__node_uuid = uuid.uuid4()
        consumer._node_control__connect_terminal_flag = True
        consumer.channel_name = "specific.terminal-browser"
        consumer.send_action = AsyncMock()
        consumer.has_permission = AsyncMock(return_value=True)

        with patch.object(BackpressureEnforcer, "try_acquire", return_value=False):
            asyncio.run(terminal_control_service.terminal_input(consumer, "x"))

        consumer.has_permission.assert_awaited_once_with("node.terminal.connect")
        consumer.send_action.assert_awaited_once_with("terminal:error", {
            "code": "NODE_BACKPRESSURE_LIMIT_EXCEEDED",
            "operation": "input_command",
        })

    def test_terminal_commands_are_sent_to_node_bus_with_origin_channel(self):
        consumer = terminal_control()
        consumer._node_control__node_uuid = uuid.uuid4()
        consumer.channel_name = "specific.terminal-browser"

        send_channel_message = AsyncMock(return_value=NodeCommandResult(
            request_id="",
            status="sent",
        ))
        with patch.object(
            default_node_command_bus,
            "send_channel_message",
            new=send_channel_message,
        ), patch.object(
            BackpressureEnforcer,
            "decrement_pending",
        ) as decrement_pending:
            asyncio.run(consumer.send_group_to_client(
                "connect_terminal",
                {
                    "host": "127.0.0.1",
                    "port": 22,
                    "username": "root",
                    "sender": consumer.channel_name,
                },
            ))

        message = send_channel_message.await_args.args[0]
        self.assertIsInstance(message, NodeChannelMessage)
        self.assertEqual(message.node_uuid, str(consumer._node_control__node_uuid))
        self.assertEqual(message.event_type, "connect_terminal")
        self.assertEqual(message.payload_key, "inline")
        self.assertEqual(message.payload["sender"], consumer.channel_name)
        decrement_pending.assert_called_once_with(str(consumer._node_control__node_uuid))

    def test_unknown_event_closes_active_node_terminal_before_consumer_stops(self):
        consumer = terminal_control()
        consumer._node_control__connect_terminal_flag = True
        consumer.base_send = AsyncMock()

        async def close_active_terminal(active_consumer):
            active_consumer._node_control__connect_terminal_flag = False

        close_terminal = AsyncMock(side_effect=close_active_terminal)
        with patch.object(terminal_consumer.terminal, "close_terminal", new=close_terminal):
            with self.assertRaises(StopConsumer):
                asyncio.run(consumer.dispatch({"type": "unexpected_control_event"}))

        close_terminal.assert_awaited_once_with(consumer)
        consumer.base_send.assert_awaited_once_with({
            "type": "websocket.close",
            "code": terminal_consumer.UNKNOWN_CHANNEL_EVENT_CLOSE_CODE,
        })


class TerminalLoginStateRollbackTests(SimpleTestCase):
    @staticmethod
    def _consumer(*, dispatch_result=None):
        consumer = SimpleNamespace(
            _node_control__connect_terminal_flag=False,
            _node_control__terminal_connect_event=None,
            _node_control__node=object(),
            _node_control__node_base_info=SimpleNamespace(system="Linux"),
            _node_control__user=SimpleNamespace(id=7, userName="terminal-user"),
            channel_name="specific.terminal-browser",
            has_permission=AsyncMock(return_value=True),
            send_group_to_client=AsyncMock(return_value=dispatch_result),
            send_action=AsyncMock(),
        )
        return consumer

    def test_invalid_credentials_do_not_leave_event_or_connect_flag(self):
        consumer = self._consumer()

        with patch.object(
            terminal_control_service.TerminalCredentialService,
            "password_from_payload",
            side_effect=terminal_control_service.TerminalCredentialError("invalid"),
        ), patch.object(
            terminal_control_service,
            "createEvent",
            new=AsyncMock(),
        ) as create_event:
            with self.assertRaises(terminal_control_service.TerminalCredentialError):
                asyncio.run(terminal_control_service.terminal_login(consumer, {
                    "username": "root",
                    "encrypted_password": "broken",
                }))

        create_event.assert_not_awaited()
        self.assertFalse(consumer._node_control__connect_terminal_flag)
        self.assertIsNone(consumer._node_control__terminal_connect_event)

    def test_dispatch_rejection_finishes_event_and_rolls_back_connect_flag(self):
        consumer = self._consumer(dispatch_result=NodeCommandResult(
            request_id="",
            status="failed",
            message="NODE_BACKPRESSURE_LIMIT_EXCEEDED",
        ))
        terminal_event = object()

        with patch.object(
            terminal_control_service,
            "createEvent",
            new=AsyncMock(return_value=terminal_event),
        ), patch.object(
            terminal_control_service,
            "createPhase",
            new=AsyncMock(),
        ), patch.object(
            terminal_control_service,
            "stopEvent",
            new=AsyncMock(),
        ) as stop_event:
            asyncio.run(terminal_control_service.terminal_login(consumer, {
                "username": "root",
            }))

        stop_event.assert_awaited_once_with(terminal_event)
        self.assertFalse(consumer._node_control__connect_terminal_flag)
        self.assertIsNone(consumer._node_control__terminal_connect_event)
        consumer.send_action.assert_awaited_once_with("terminal:login_failed")

    def test_close_rejection_still_finishes_local_event_state(self):
        terminal_event = object()
        consumer = self._consumer(dispatch_result=NodeCommandResult(
            request_id="",
            status="failed",
            message="NODE_BACKPRESSURE_LIMIT_EXCEEDED",
        ))
        consumer._node_control__connect_terminal_flag = True
        consumer._node_control__terminal_connect_event = terminal_event

        with patch.object(
            terminal_control_service,
            "createPhase",
            new=AsyncMock(),
        ) as create_phase, patch.object(
            terminal_control_service,
            "stopEvent",
            new=AsyncMock(),
        ) as stop_event:
            asyncio.run(terminal_control_service.close_terminal(consumer))

        create_phase.assert_awaited_once_with(
            terminal_event,
            "终端连接关闭(派发失败)",
        )
        stop_event.assert_awaited_once_with(terminal_event)
        self.assertFalse(consumer._node_control__connect_terminal_flag)
        self.assertIsNone(consumer._node_control__terminal_connect_event)
        consumer.send_action.assert_awaited_once_with("terminal:error", {
            "code": "NODE_BACKPRESSURE_LIMIT_EXCEEDED",
            "operation": "close_terminal",
        })

    def test_late_ready_after_close_is_ignored(self):
        consumer = self._consumer()
        consumer._node_control__connect_terminal_flag = False
        consumer._node_control__terminal_connect_event = None

        with patch.object(
            terminal_control_service,
            "createPhase",
            new=AsyncMock(),
        ) as create_phase, patch.object(
            terminal_control_service.Node_TerminalRecord.objects,
            "acreate",
            new=AsyncMock(),
        ) as create_record:
            asyncio.run(terminal_control_service.terminal_ready(consumer, {
                "session_id": "late-session-a",
            }))

        create_phase.assert_not_awaited()
        create_record.assert_not_awaited()
        consumer.send_action.assert_not_awaited()
