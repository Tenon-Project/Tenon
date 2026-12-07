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

    def test_node_command_bus_dispatches_control_group_event_only(self):
        class Adapter:
            def __init__(self):
                self.sent = None

            def send_to_group_sync(self, group_name, event):
                self.sent = (group_name, event)

        adapter = Adapter()
        bus = NodeCommandBus(adapter=adapter)
        result = bus.send_control_message_sync(
            NodeChannelMessage(
                node_uuid="node-a",
                event_type="terminal_output",
                payload={"line": "ok"},
                payload_key="inline",
                request_id="req-1",
            )
        )
        self.assertEqual(result.status, "sent")
        self.assertEqual(adapter.sent[0], "NodeControl_node-a")
        self.assertEqual(adapter.sent[1]["type"], "terminal_output")
        self.assertEqual(adapter.sent[1]["line"], "ok")


if __name__ == "__main__":
    unittest.main()
