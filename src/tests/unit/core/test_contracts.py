"""核心契约对象与节点命令总线的单元测试。"""
import unittest
from dataclasses import FrozenInstanceError, asdict
from datetime import datetime

from src.apps.core.contracts import AuthPrincipal, DomainEvent, RequestContext
from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import NodeCommandBus


class CoreContractTests(unittest.TestCase):
    """核心契约不可变性与命令总线派发测试。"""

    def test_core_contracts_are_frozen(self):
        """核心契约实例应是冻结的，不允许修改字段。"""
        principal = AuthPrincipal.from_user(1, "admin", ("all",))
        with self.assertRaises(FrozenInstanceError):
            principal.username = "other"

    def test_request_context_asdict(self):
        """请求上下文应可序列化为字典且保留主体信息。"""
        principal = AuthPrincipal.from_user(1, "admin", ("viewAllNode",))
        context = RequestContext("req-1", principal, ip="127.0.0.1")
        self.assertEqual(asdict(context)["principal"]["username"], "admin")

    def test_domain_event_contract(self):
        """领域事件应携带触发主体与载荷。"""
        principal = AuthPrincipal.from_node("node-a")
        event = DomainEvent("evt-1", "node.online", datetime.now(), principal, {"node_uuid": "node-a"})
        self.assertEqual(event.actor, principal)

    def test_node_command_bus_dispatches_control_group_event_only(self):
        """命令总线应只向对应节点的控制分组派发事件。"""
        class Adapter:
            """记录总线派发结果的适配器替身。"""

            def __init__(self):
                """初始化派发记录为空。"""
                self.sent = None

            def send_to_group_sync(self, group_name, event):
                """记录分组名与事件内容。"""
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
