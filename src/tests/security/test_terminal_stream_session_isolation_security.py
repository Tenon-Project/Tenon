from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from django.test import SimpleTestCase

from src.apps.node_manager.node_client import terminal
from src.apps.node_manager.services.terminal_bridge import TerminalBridge


class TerminalStreamSessionIsolationSecurityTests(SimpleTestCase):
    def test_terminal_stream_cannot_emit_output_for_another_session(self):
        control = SimpleNamespace(
            channel_name="node-control",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
        )
        bridge = TerminalBridge(control, "node-a")
        bridge.bind_consumer_state(control)
        control._node_client__tty_uuid.update({
            "browser-a": "session-a",
            "browser-b": "session-b",
        })

        stream_a = SimpleNamespace(
            _node_client__session=SimpleNamespace(terminal=bridge),
            _node_client__node_uuid="node-a",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
            scope={"url_route": {"kwargs": {"session_id": "session-a"}}},
        )
        bridge.bind_consumer_state(stream_a)

        send_channel_event = AsyncMock()
        with patch.object(
            terminal.default_node_command_bus,
            "send_channel_event",
            new=send_channel_event,
        ):
            asyncio.run(terminal.handle_terminal_output(stream_a, {
                "uuid": "session-b",
                "output": "cross-session-secret",
            }))

        send_channel_event.assert_not_awaited()
