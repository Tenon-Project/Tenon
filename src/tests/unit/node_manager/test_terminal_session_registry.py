from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch

from channels.exceptions import StopConsumer
from django.test import SimpleTestCase

from src.apps.node_manager.node_client import terminal
from src.apps.node_manager.services.terminal_bridge import TerminalBridge


class TerminalSessionRegistryTests(SimpleTestCase):
    def test_close_while_opening_cancels_pending_and_reclaims_late_session(self):
        consumer = SimpleNamespace(
            channel_name="node-control",
            _node_client__node_uuid="node-a",
            _node_client__node_terminal_record_dir="/tmp",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
            send_action=AsyncMock(),
        )

        async def scenario():
            await terminal.connect_terminal(consumer, {
                "host": "127.0.0.1",
                "port": 22,
                "username": "root",
                "password_encrypted": "",
                "sender": "browser-a",
            })
            pending_index = next(iter(consumer._node_client__init_tty_queue))
            consumer.send_action.reset_mock()

            await terminal.close_terminal(consumer, {"sender": "browser-a"})
            self.assertEqual(consumer._node_client__init_tty_queue, {})
            consumer.send_action.assert_not_awaited()

            await terminal.create_terminal_session(consumer, {
                "index": pending_index,
                "uuid": "late-session-a",
            })

        asyncio.run(scenario())

        consumer.send_action.assert_awaited_once_with(
            terminal.TERMINAL_CLOSE_SESSION,
            {"uuid": "late-session-a"},
        )
        self.assertEqual(consumer._node_client__tty_uuid, {})
        self.assertEqual(consumer._node_client__terminal_record_fd, {})

    def test_node_session_cleanup_closes_records_and_clears_all_bound_views(self):
        control = SimpleNamespace(
            channel_name="control-a",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
        )
        stream = SimpleNamespace(
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
        )
        bridge = TerminalBridge(control, "node-a")
        bridge.bind_consumer_state(stream)
        record = Mock()
        control._node_client__init_tty_queue["pending-a"] = "browser-a"
        control._node_client__tty_uuid["browser-a"] = "session-a"
        control._node_client__terminal_record_fd["session-a"] = record

        asyncio.run(bridge.close_all())

        record.close.assert_called_once_with()
        self.assertEqual(control._node_client__init_tty_queue, {})
        self.assertEqual(control._node_client__tty_uuid, {})
        self.assertEqual(control._node_client__terminal_record_fd, {})
        self.assertEqual(stream._node_client__tty_uuid, {})

    def test_terminal_stream_reconnect_binds_existing_node_session_without_clearing_it(self):
        from src.apps.node_manager.node_client import multi_channel

        control = SimpleNamespace(
            channel_name="control-a",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
        )
        bridge = TerminalBridge(control, "node-a")
        bridge.bind_consumer_state(control)
        control._node_client__tty_uuid["browser-a"] = "session-a"
        session = SimpleNamespace(terminal=bridge)
        node = SimpleNamespace(uuid="node-a", name="node-a")
        base_info = SimpleNamespace()

        class NodeQuery:
            async def afirst(self):
                return node

        class NodeObjects:
            def filter(self, **_kwargs):
                return NodeQuery()

        class FakeNode:
            objects = NodeObjects()

        class BaseInfoObjects:
            async def aget(self, **_kwargs):
                return base_info

        class FakeNodeBaseInfo:
            objects = BaseInfoObjects()

        node_manager_config = SimpleNamespace(terminal_record_save_dir="/tmp")
        setting_config = SimpleNamespace(get_config=lambda: SimpleNamespace())

        def get_app_config(name):
            if name == "node_manager":
                return node_manager_config
            if name == "setting":
                return setting_config
            raise AssertionError(f"unexpected app config: {name}")

        async def scenario():
            stream = multi_channel.NodeTerminalStreamConsumer()
            stream.scope = {
                "node_uuid": "node-a",
                "username": "node-a",
                "is_node": True,
                "client": ("127.0.0.1", 12345),
                "url_route": {"kwargs": {"session_id": "session-a"}},
            }
            stream.accept = AsyncMock()

            with patch.object(multi_channel, "Node", FakeNode), \
                    patch.object(multi_channel, "Node_BaseInfo", FakeNodeBaseInfo), \
                    patch.object(multi_channel, "get_node_session", return_value=session), \
                    patch.object(multi_channel, "_register_channel") as register_channel, \
                    patch.object(multi_channel, "_unregister_channel") as unregister_channel, \
                    patch.object(multi_channel.apps, "get_app_config", side_effect=get_app_config):
                await stream._connect_impl()
                self.assertIs(stream._node_client__tty_uuid, control._node_client__tty_uuid)
                self.assertEqual(stream._node_client__tty_uuid["browser-a"], "session-a")
                register_channel.assert_called_once_with("node-a", "terminal_stream", stream)

                with self.assertRaises(StopConsumer):
                    await stream.disconnect(1006)
                unregister_channel.assert_called_once_with("node-a", "terminal_stream", stream)

            self.assertEqual(control._node_client__tty_uuid["browser-a"], "session-a")

        asyncio.run(scenario())

    def test_bridge_state_is_per_node_and_shared_only_with_bound_consumers(self):
        control_a = SimpleNamespace(
            channel_name="control-a",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
        )
        control_b = SimpleNamespace(
            channel_name="control-b",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
        )
        bridge_a = TerminalBridge(control_a, "node-a")
        bridge_b = TerminalBridge(control_b, "node-b")
        stream_a = SimpleNamespace(
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
        )

        bridge_a.bind_consumer_state(control_a)
        bridge_a.bind_consumer_state(stream_a)
        bridge_b.bind_consumer_state(control_b)
        control_a._node_client__tty_uuid["browser-a"] = "session-a"

        self.assertIs(stream_a._node_client__tty_uuid, control_a._node_client__tty_uuid)
        self.assertIsNot(control_b._node_client__tty_uuid, control_a._node_client__tty_uuid)
        self.assertNotIn("browser-a", control_b._node_client__tty_uuid)

    def test_pending_terminal_requests_remain_bounded(self):
        consumer = SimpleNamespace(
            channel_name="node-control",
            _node_client__node_uuid="node-a",
            _node_client__init_tty_queue={},
            _node_client__tty_uuid={},
            _node_client__terminal_record_fd={},
            send_action=AsyncMock(),
        )
        bridge = TerminalBridge(consumer, "node-a")
        bridge.bind_consumer_state(consumer)
        consumer._node_client__session = SimpleNamespace(terminal=bridge)

        async def scenario():
            send_channel_event = AsyncMock()
            with patch.object(
                terminal.default_node_command_bus,
                "send_channel_event",
                new=send_channel_event,
            ):
                for index in range(terminal.MAX_TERMINAL_SESSIONS_PER_NODE + 1):
                    await terminal.connect_terminal(consumer, {
                        "host": "127.0.0.1",
                        "port": 22,
                        "username": "root",
                        "password_encrypted": "",
                        "sender": f"browser-{index}",
                    })
            return send_channel_event

        send_channel_event = asyncio.run(scenario())

        self.assertLessEqual(
            len(consumer._node_client__init_tty_queue),
            terminal.MAX_TERMINAL_SESSIONS_PER_NODE,
        )
        send_channel_event.assert_awaited()
