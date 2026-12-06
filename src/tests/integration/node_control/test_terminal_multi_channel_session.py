from __future__ import annotations

import asyncio
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from django.test import SimpleTestCase

from src.apps.node_manager.node_client import terminal
from src.apps.node_manager.services.terminal_bridge import TerminalBridge


class TerminalMultiChannelSessionIntegrationTests(SimpleTestCase):
    def test_output_close_and_stream_reconnect_share_control_session_state(self):
        async def scenario():
            with TemporaryDirectory() as record_dir:
                control = SimpleNamespace(
                    channel_name="node-control-channel",
                    _node_client__node_uuid="node-a",
                    _node_client__node_terminal_record_dir=record_dir,
                    _node_client__init_tty_queue={},
                    _node_client__tty_uuid={},
                    _node_client__terminal_record_fd={},
                    send_action=AsyncMock(),
                )
                bridge = TerminalBridge(control, "node-a")
                session = SimpleNamespace(terminal=bridge)
                control._node_client__session = session
                bridge.bind_consumer_state(control)

                browser_channel = "specific.browser-terminal"
                await terminal.connect_terminal(control, {
                    "host": "127.0.0.1",
                    "port": 22,
                    "username": "root",
                    "password_encrypted": "",
                    "sender": browser_channel,
                })
                create_payload = control.send_action.await_args.args[1]
                request_index = create_payload["index"]

                first_stream = SimpleNamespace(
                    _node_client__session=session,
                    _node_client__node_uuid="node-a",
                    _node_client__node_terminal_record_dir=record_dir,
                    _node_client__init_tty_queue={},
                    _node_client__tty_uuid={},
                    _node_client__terminal_record_fd={},
                    scope={"url_route": {"kwargs": {"session_id": "f0010000-0000-4000-8000-000000000001"}}},
                )
                bridge.bind_consumer_state(first_stream)

                sent = []

                async def capture(channel_name, message):
                    sent.append((channel_name, message))

                with patch.object(
                    terminal.default_node_command_bus,
                    "send_channel_event",
                    new=AsyncMock(side_effect=capture),
                ):
                    await terminal.create_terminal_session(first_stream, {
                        "index": request_index,
                        "uuid": "f0010000-0000-4000-8000-000000000001",
                    })

                    # terminal_stream 传输断开重连后，新 consumer 重新绑定同一
                    # NodeSession，仍应找到原 browser sender。
                    reconnected_stream = SimpleNamespace(
                        _node_client__session=session,
                        _node_client__node_uuid="node-a",
                        _node_client__node_terminal_record_dir=record_dir,
                        _node_client__init_tty_queue={},
                        _node_client__tty_uuid={},
                        _node_client__terminal_record_fd={},
                        scope={"url_route": {"kwargs": {"session_id": "f0010000-0000-4000-8000-000000000001"}}},
                    )
                    bridge.bind_consumer_state(reconnected_stream)
                    await terminal.handle_terminal_output(reconnected_stream, {
                        "uuid": "f0010000-0000-4000-8000-000000000001",
                        "output": "stream-output",
                    })

                self.assertEqual(
                    [channel_name for channel_name, _message in sent],
                    [browser_channel, browser_channel],
                )
                self.assertEqual(sent[0][1].event_type, "terminal_ready")
                self.assertEqual(sent[1][1].event_type, "terminal_output")
                self.assertEqual(sent[1][1].payload, {"output": "stream-output"})

                await terminal.close_terminal(control, {"sender": browser_channel})
                close_action, close_payload = control.send_action.await_args.args
                self.assertEqual(close_action, "terminal:close_session")
                self.assertEqual(close_payload, {"uuid": "f0010000-0000-4000-8000-000000000001"})
                self.assertNotIn(browser_channel, control._node_client__tty_uuid)
                self.assertNotIn("f0010000-0000-4000-8000-000000000001", control._node_client__terminal_record_fd)

        asyncio.run(scenario())
