import unittest
from dataclasses import FrozenInstanceError, asdict
from datetime import datetime

from src.apps.core.contracts import AuthPrincipal, DomainEvent, RequestContext
from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import NodeCommandBus


class CoreContractTests(unittest.TestCase):
    def test_core_contracts_are_frozen(self):
        principal = AuthPrincipal.from_user(1, "admin", ("all",))
        with self.assertRaises(FrozenInstanceError):
            principal.username = "other"

    def test_request_context_asdict(self):
        principal = AuthPrincipal.from_user(1, "admin", ("viewAllNode",))
        context = RequestContext("req-1", principal, ip="127.0.0.1")
        self.assertEqual(asdict(context)["principal"]["username"], "admin")

    def test_domain_event_contract(self):
        principal = AuthPrincipal.from_node("node-a")
        event = DomainEvent("evt-1", "node.online", datetime.now(), principal, {"node_uuid": "node-a"})
        self.assertEqual(event.actor, principal)

    def test_node_channel_message_builds_legacy_consumer_event(self):
        class Adapter:
            def __init__(self):
                self.sent = None

            def send_to_node_sync(self, node_uuid, event):
                self.sent = (node_uuid, event)

        adapter = Adapter()
        bus = NodeCommandBus(adapter=adapter)
        result = bus.send_channel_message_sync(NodeChannelMessage(
            node_uuid="node-a",
            event_type="docker_action",
            action="docker:container:list",
            payload={"request_id": "req-1"},
            payload_key="data",
            request_id="req-1",
            response_cache_key="docker:req-1",
            request_user_id=7,
        ))

        self.assertEqual(result.status, "sent")
        self.assertEqual(adapter.sent[0], "node-a")
        self.assertEqual(adapter.sent[1]["type"], "docker_action")
        self.assertEqual(adapter.sent[1]["data"]["request_id"], "req-1")
        self.assertEqual(adapter.sent[1]["response_cache_key"], "docker:req-1")

    def test_node_channel_message_respects_backpressure(self):
        class Adapter:
            def __init__(self):
                self.sent = None

            def send_to_node_sync(self, node_uuid, event):
                self.sent = (node_uuid, event)

        class BlockAllBackpressure:
            calls = []

            @staticmethod
            def try_acquire(node_uuid):
                BlockAllBackpressure.calls.append(node_uuid)
                return False

        adapter = Adapter()
        bus = NodeCommandBus(adapter=adapter, backpressure_enforcer=BlockAllBackpressure)
        result = bus.send_channel_message_sync(NodeChannelMessage(
            node_uuid="node-a",
            event_type="docker_action",
            action="docker:container:list",
            payload={"request_id": "req-1"},
            payload_key="data",
            request_id="req-1",
        ))

        self.assertEqual(result.status, "failed")
        self.assertEqual(result.message, "NODE_BACKPRESSURE_LIMIT_EXCEEDED")
        self.assertEqual(BlockAllBackpressure.calls, ["node-a"])
        self.assertIsNone(adapter.sent)


if __name__ == "__main__":
    unittest.main()
