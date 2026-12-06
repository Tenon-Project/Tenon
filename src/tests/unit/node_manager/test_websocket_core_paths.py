"""node_manager WebSocket 核心路径测试。

测试 node_client consumer 的 action 注册表、lifecycle 逻辑和 telemetry 校验。
由于 WebSocket 测试需要异步事件循环，这里使用单元测试方式验证核心逻辑。
"""
import asyncio
import time
import uuid
from types import SimpleNamespace

from unittest.mock import patch, MagicMock, AsyncMock
from django.test import TestCase, TransactionTestCase, override_settings
from django.utils import timezone


class NodeClientActionsRegistryTest(TransactionTestCase):
    """node_client actions 注册表完整性测试"""

    def test_actions_registry_is_frozen(self):
        """actions 注册表是不可变的 MappingProxyType"""
        from src.apps.node_manager.node_client.consumer import node_client
        from types import MappingProxyType
        self.assertIsInstance(node_client.actions, MappingProxyType)

    def test_heartbeat_action_registered(self):
        """NODE_HEARTBEAT action 已注册"""
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.protocol import NODE_HEARTBEAT
        self.assertIn(NODE_HEARTBEAT, node_client.actions)

    def test_ping_action_registered(self):
        """PING action 已注册"""
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.protocol import PING
        self.assertIn(PING, node_client.actions)

    def test_upload_running_data_action_registered(self):
        """NODE_UPLOAD_RUNNING_DATA action 已注册"""
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.protocol import NODE_UPLOAD_RUNNING_DATA
        self.assertIn(NODE_UPLOAD_RUNNING_DATA, node_client.actions)

    def test_handshake_action_registered(self):
        """NODE_HANDSHAKE action 已注册"""
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.protocol import NODE_HANDSHAKE
        self.assertIn(NODE_HANDSHAKE, node_client.actions)

    def test_terminal_return_session_registered(self):
        """TERMINAL_RETURN_SESSION action 已注册"""
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.protocol import TERMINAL_RETURN_SESSION
        self.assertIn(TERMINAL_RETURN_SESSION, node_client.actions)

    def test_all_registered_actions_are_callable(self):
        """所有注册的 action handler 都是可调用的"""
        from src.apps.node_manager.node_client.consumer import node_client
        for action_name, handler in node_client.actions.items():
            self.assertTrue(callable(handler), f"action {action_name} handler is not callable")

    def test_legacy_node_client_uses_unified_action_registry(self):
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS

        self.assertEqual(set(node_client.actions), set(WEBSOCKET_ACTIONS))

    def test_legacy_node_client_binds_channel_event_handlers(self):
        from src.apps.node_manager.node_client.consumer import node_client

        self.assertTrue(callable(getattr(node_client, "send_message", None)))
        self.assertTrue(callable(getattr(node_client, "collect_drift_probe", None)))

    def test_protocol_response_handlers_registered(self):
        from src.apps.node_manager.node_client.registry import WEBSOCKET_ACTIONS
        from src.apps.node_manager.protocol import (
            DRIFT_PROBE_RESULT,
            ERROR_ACTION_FAILED,
            PANEL_UPGRADE_FAILED,
            PANEL_UPGRADE_STARTED,
        )

        for action in (DRIFT_PROBE_RESULT, ERROR_ACTION_FAILED, PANEL_UPGRADE_STARTED, PANEL_UPGRADE_FAILED):
            self.assertIn(action, WEBSOCKET_ACTIONS)

    def test_upgrade_started_updates_the_persisted_upgrade_operation(self):
        from src.apps.node_manager.models import Node, NodeAgentUpgradeOperation
        from src.apps.node_manager.node_client import upgrade

        node = Node.objects.create(
            name="upgrade-event-node",
            token_hash="upgrade-event-token-hash",
            token_salt="upgrade-event-token-salt",
        )
        request_id = uuid.uuid4()
        operation = NodeAgentUpgradeOperation.objects.create(
            node=node,
            request_id=request_id,
            idempotency_key="upgrade-event-started-20260717",
            target_version="1.2.3",
            payload={"request_id": str(request_id), "version": "1.2.3"},
            status=NodeAgentUpgradeOperation.Status.SENT,
            deadline_at=timezone.now(),
        )

        class Consumer:
            _node_client__node_uuid = str(node.uuid)

        asyncio.run(upgrade.upgrade_started(Consumer(), {
            "request_id": str(request_id),
            "version": "1.2.3",
        }))

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeAgentUpgradeOperation.Status.RUNNING)
        self.assertEqual(operation.result, {"request_id": str(request_id), "version": "1.2.3"})
        self.assertIsNotNone(operation.started_at)

    def test_action_failed_caches_failed_node_action_status(self):
        from django.core.cache import cache
        from src.apps.node_manager.node_client import errors

        class Consumer:
            _node_client__node_uuid = "node-error-1"

        cache.delete("node_action:node-error-1:req-error-1")
        asyncio.run(errors.action_failed(Consumer(), {
            "request_id": "req-error-1",
            "action": "node:upgrade",
            "error": "boom",
        }))

        cached = cache.get("node_action:node-error-1:req-error-1")
        self.assertEqual(cached["status"], "failed")
        self.assertFalse(cached["result"]["ok"])
        self.assertEqual(cached["result"]["action"], "node:upgrade")

    def test_drift_probe_result_uses_verified_node(self):
        from src.apps.node_manager.node_client import commands

        class Consumer:
            _node_client__node_uuid = "node-drift-1"
            _node_client__node = object()

        with patch("src.apps.group.drift.services.drift_service.DriftService.process_result") as process_result:
            asyncio.run(commands.drift_probe_result(Consumer(), {
                "request_id": "run-1",
                "results": [{"probe_uuid": "probe-1", "value": "ok"}],
            }))

        process_result.assert_called_once()
        self.assertEqual(process_result.call_args.kwargs["run_uuid"], "run-1")
        self.assertEqual(process_result.call_args.kwargs["node_uuid"], "node-drift-1")
        self.assertIs(process_result.call_args.kwargs["verified_node"], Consumer._node_client__node)

    def test_multi_channel_whitelists_match_protocol_action_names(self):
        from src.apps.node_manager.node_client.multi_channel import (
            _COMMAND_ACTIONS,
            _TELEMETRY_ACTIONS,
            _TERMINAL_ACTIONS,
        )

        for action in ("task:process_start", "task:process_output", "task:process_stop"):
            self.assertIn(action, _COMMAND_ACTIONS)
        for action in ("file_download:success", "file_download:failure"):
            self.assertIn(action, _COMMAND_ACTIONS)
        self.assertIn("safe:Terminal_not_enabled", _TERMINAL_ACTIONS)
        self.assertIn("drift:probe_result", _TELEMETRY_ACTIONS)

    def test_multi_channel_control_reconnect_marks_system_operations_online(self):
        from src.apps.node_manager.node_client import multi_channel
        from src.apps.node_manager.services.system_operations import NodeSystemOperationService

        with patch.object(NodeSystemOperationService, "mark_node_online") as mark_online:
            asyncio.run(multi_channel._mark_system_operation_node_online("node-reconnect-1"))

        mark_online.assert_called_once_with("node-reconnect-1")

    def test_secondary_channel_without_control_session_closes_recoverably(self):
        from src.apps.node_manager.node_client import multi_channel

        node = SimpleNamespace(uuid="node-a", name="node-a")

        class Query:
            async def afirst(self):
                return node

        class Objects:
            def filter(self, **kwargs):
                return Query()

        class FakeNode:
            objects = Objects()

        node_manager_config = SimpleNamespace(terminal_record_save_dir="/tmp")
        setting_config = SimpleNamespace(get_config=lambda: SimpleNamespace())

        def get_app_config(name):
            if name == "node_manager":
                return node_manager_config
            if name == "setting":
                return setting_config
            raise AssertionError(f"unexpected app config: {name}")

        consumer = multi_channel.NodeTelemetryConsumer()
        consumer.scope = {
            "node_uuid": "node-a",
            "username": "node-a",
            "is_node": True,
            "client": ("127.0.0.1", 12345),
        }
        consumer.accept = AsyncMock()
        consumer.close = AsyncMock()

        with patch.object(multi_channel, "Node", FakeNode), \
                patch.object(multi_channel, "get_node_session", return_value=None), \
                patch.object(multi_channel.apps, "get_app_config", side_effect=get_app_config):
            asyncio.run(consumer._connect_impl())

        consumer.accept.assert_awaited_once_with()
        consumer.close.assert_awaited_once_with(4409)


class NodeProtocolConstantsTest(TestCase):
    """节点协议常量完整性测试"""

    def test_core_protocol_constants_exist(self):
        """核心协议常量存在"""
        from src.apps.node_manager.protocol import (
            NODE_HEARTBEAT, NODE_INIT_CONFIG, NODE_UPLOAD_RUNNING_DATA,
            NODE_HANDSHAKE, PING, NODE_REFRESH_INFO, NODE_UPLOAD_MSG,
        )
        for const in [NODE_HEARTBEAT, NODE_INIT_CONFIG, NODE_UPLOAD_RUNNING_DATA,
                       NODE_HANDSHAKE, PING, NODE_REFRESH_INFO, NODE_UPLOAD_MSG]:
            self.assertIsNotNone(const)
            self.assertIsInstance(const, str)

    def test_terminal_protocol_constants_exist(self):
        """终端协议常量存在"""
        from src.apps.node_manager.protocol import (
            TERMINAL_RETURN_SESSION, TERMINAL_OUTPUT, TERMINAL_NOT_ENABLED,
            TERMINAL_LOGIN_FAILED,
        )
        for const in [TERMINAL_RETURN_SESSION, TERMINAL_OUTPUT,
                       TERMINAL_NOT_ENABLED, TERMINAL_LOGIN_FAILED]:
            self.assertIsNotNone(const)

    def test_command_protocol_constants_exist(self):
        """命令执行协议常量存在"""
        from src.apps.node_manager.protocol import (
            EXECUTE_START, EXECUTE_OUTPUT, EXECUTE_STOP,
            TASK_PROCESS_START, TASK_PROCESS_OUTPUT, TASK_PROCESS_STOP,
        )
        for const in [EXECUTE_START, EXECUTE_OUTPUT, EXECUTE_STOP,
                       TASK_PROCESS_START, TASK_PROCESS_OUTPUT, TASK_PROCESS_STOP]:
            self.assertIsNotNone(const)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class NodeLifecycleHelpersTest(TestCase):
    """节点生命周期辅助函数测试"""

    def test_node_session_create(self):
        """NodeSession 可以创建"""
        from unittest.mock import MagicMock
        from src.apps.node_manager.services.node_session import NodeSession
        mock_consumer = MagicMock()
        session = NodeSession(consumer=mock_consumer, node_uuid="test-uuid", node_name="test-node")
        self.assertEqual(session.node_uuid, "test-uuid")
        self.assertEqual(session.node_name, "test-node")

    def test_connect_missing_node_uses_single_lookup(self):
        from src.apps.node_manager.node_client import lifecycle

        class Query:
            async def afirst(self):
                return None

        class Objects:
            def __init__(self):
                self.calls = 0

            def filter(self, **kwargs):
                self.calls += 1
                return Query()

        objects = Objects()

        class FakeNode:
            pass

        FakeNode.objects = objects

        consumer = MagicMock()
        consumer.scope = {"node_uuid": "node-a", "username": "node-name"}
        consumer.close = AsyncMock()

        with patch.object(lifecycle, "Node", FakeNode):
            asyncio.run(lifecycle.connect(consumer))

        self.assertEqual(objects.calls, 1)
        # 4001 是认证失败用的应用层关闭码（RFC 6455 要求 1000-4999），由提交
        # 0583f887 从非法的 -1 改入，供节点识别为可重连的认证类失败。
        consumer.close.assert_awaited_once_with(4001)


class NodeControlOverviewEventsTest(TestCase):
    """节点控制概览事件测试"""

    def test_node_online_sends_status_payload_and_refreshes_initial_data(self):
        from src.apps.node_manager.control import overview

        class FakeConsumer:
            def __init__(self):
                self._node_control__node_uuid = "node-a"
                self._node_control__node = SimpleNamespace(name="node-name")
                self._node_control__node_base_info = SimpleNamespace(online=False)
                self.sent = []

            async def send_action(self, action, payload=None):
                self.sent.append((action, payload))

        consumer = FakeConsumer()

        with patch.object(overview, "send_initial_data", new=AsyncMock()) as send_initial_data:
            asyncio.run(overview.node_online(consumer, {}))

        self.assertTrue(consumer._node_control__node_base_info.online)
        self.assertEqual(consumer.sent, [
            ("node:online", {
                "node_uuid": "node-a",
                "node_name": "node-name",
                "node_online": True,
            })
        ])
        send_initial_data.assert_awaited_once_with(consumer)

    def test_node_offline_sends_status_payload(self):
        from src.apps.node_manager.control import overview

        class FakeConsumer:
            def __init__(self):
                self._node_control__node_uuid = "node-a"
                self._node_control__node = SimpleNamespace(name="node-name")
                self._node_control__node_base_info = SimpleNamespace(online=True)
                self.sent = []

            async def send_action(self, action, payload=None):
                self.sent.append((action, payload))

        consumer = FakeConsumer()

        asyncio.run(overview.node_offline(consumer, {}))

        self.assertFalse(consumer._node_control__node_base_info.online)
        self.assertEqual(consumer.sent, [
            ("node:offline", {
                "node_uuid": "node-a",
                "node_name": "node-name",
                "node_online": False,
            })
        ])


class NodeControlTerminalEventsTest(TestCase):
    """节点控制终端事件测试"""

    def test_terminal_input_forwards_raw_command_string(self):
        from src.apps.node_manager.control import terminal

        class FakeConsumer:
            def __init__(self):
                self._node_control__connect_terminal_flag = True
                self.channel_name = "control-channel"
                self.sent = []
                self.permissions_checked = []

            async def send_group_to_client(self, event_type: str, data: dict):
                self.sent.append((event_type, data))

            async def has_permission(self, code: str) -> bool:
                self.permissions_checked.append(code)
                return True

        consumer = FakeConsumer()

        asyncio.run(terminal.terminal_input(consumer, "pwd"))

        self.assertEqual(consumer.permissions_checked, ["node.terminal.connect"])
        self.assertEqual(consumer.sent, [
            ("input_command", {
                "command": "pwd",
                "sender": "control-channel",
            })
        ])


class TelemetryValidationTest(TestCase):
    """遥测数据校验测试"""

    def test_validate_running_data_rejects_empty(self):
        """validate_running_data 拒绝空数据"""
        from src.apps.node_manager.node_client.telemetry import validate_running_data
        result = validate_running_data({})
        self.assertFalse(result)

    def test_validate_running_data_rejects_none(self):
        """validate_running_data 拒绝 None"""
        from src.apps.node_manager.node_client.telemetry import validate_running_data
        result = validate_running_data(None)
        self.assertFalse(result)

    def test_validate_running_data_accepts_valid_cpu(self):
        """validate_running_data 接受有效 CPU 数据"""
        from src.apps.node_manager.node_client.telemetry import validate_running_data
        data = {
            "cpu": {"usage": 50.0, "core_usage": [50.0, 60.0]},
            "memory": {"used": 4_000_000_000},
            "swap": {"used": 0},
            "disk": {"partition_list": [{"total": 100, "used": 50, "free": 50}], "io": {"read_bytes": 0, "write_bytes": 0}},
            "network": {"io": {}},
            "loadavg": [0.5, 0.6, 0.7],
        }
        result = validate_running_data(data)
        self.assertTrue(result)

    def test_swap_none_is_normalized_to_zero(self):
        from src.apps.node_manager.node_client.telemetry import _numeric_or_zero, validate_running_data

        data = {
            "cpu": {"usage": 50.0, "core_usage": [50.0, 60.0]},
            "memory": {"used": 4_000_000_000},
            "swap": {"used": None},
            "disk": {"partition_list": [{"total": 100, "used": 50, "free": 50}], "io": {"read_bytes": 0, "write_bytes": 0}},
            "network": {"io": {}},
            "loadavg": [0.5, 0.6, 0.7],
        }

        self.assertTrue(validate_running_data(data))
        self.assertEqual(_numeric_or_zero(data["swap"]["used"]), 0)

    def test_network_alarm_end_sets_end_time_not_start_time(self):
        from src.apps.node_manager.node_client import telemetry

        class DisabledRule:
            def is_enable(self):
                return False

        class NetworkRule:
            send_threshold = 10
            send_threshold_unit = "B/s"
            receive_threshold = 10
            receive_threshold_unit = "B/s"

            def is_enable(self):
                return True

        consumer = MagicMock()
        consumer._node_client__alarm = True
        consumer._node_client__node_uuid = "node-a"
        consumer._node_client__alarm_setting = MagicMock(
            cpu=DisabledRule(),
            memory=DisabledRule(),
            network=NetworkRule(),
            disk=[],
        )
        consumer._node_client__alarm_status = {
            "cpu": {"event_start_time": None, "event_end_time": None, "event": None},
            "memory": {"event_start_time": None, "event_end_time": None, "event": None},
            "network": {
                "send": {"alerted": False, "event_start_time": 1, "event_end_time": None, "event": None},
                "recv": {"alerted": False, "event_start_time": 1, "event_end_time": None, "event": None},
            },
            "disk": {},
        }
        payload = {
            "cpu": {"usage": 0},
            "memory": {"used": 0},
            "disk": {"partition_list": []},
            "network": {"io": {"_all": {"bytes_sent": 0, "bytes_recv": 0}}},
        }

        with patch.object(telemetry, "network_send_alarm_event", new=AsyncMock()) as send_alarm, \
                patch.object(telemetry.screenUtil, "new_alarming"):
            asyncio.run(telemetry.handle_alarm_event(consumer, payload))

        self.assertIsNotNone(consumer._node_client__alarm_status["network"]["send"]["event_end_time"])
        self.assertIsNotNone(consumer._node_client__alarm_status["network"]["recv"]["event_end_time"])
        send_alarm.assert_any_await(consumer, "send", end=True)
        send_alarm.assert_any_await(consumer, "recv", end=True)

    def test_network_alarm_skipped_without_io_all_instead_of_keyerror(self):
        """payload 缺少聚合伪接口 _all 时必须跳过网络告警，不能中断整轮遥测。"""
        from src.apps.node_manager.node_client import telemetry

        class DisabledRule:
            def is_enable(self):
                return False

        class NetworkRule:
            send_threshold = 10
            send_threshold_unit = "B/s"
            receive_threshold = 10
            receive_threshold_unit = "B/s"

            def is_enable(self):
                return True

        consumer = MagicMock()
        consumer._node_client__alarm = True
        consumer._node_client__node_uuid = "node-a"
        consumer._node_client__alarm_setting = MagicMock(
            cpu=DisabledRule(), memory=DisabledRule(), network=NetworkRule(), disk=[],
        )
        consumer._node_client__alarm_status = {
            "cpu": {"event_start_time": None, "event_end_time": None, "event": None},
            "memory": {"event_start_time": None, "event_end_time": None, "event": None},
            "network": {
                "send": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
                "recv": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
            },
            "disk": {},
        }
        payload = {
            "cpu": {"usage": 0},
            "memory": {"used": 0},
            "disk": {"partition_list": []},
            "network": {"io": {}},
        }

        with patch.object(telemetry, "network_send_alarm_event", new=AsyncMock()) as send_alarm, \
                patch.object(telemetry.screenUtil, "new_alarming"):
            asyncio.run(telemetry.handle_alarm_event(consumer, payload))

        send_alarm.assert_not_awaited()

    def test_disabled_disk_rule_method_is_actually_called(self):
        """磁盘规则的 is_enable 必须调用而不是做真值判断。

        回归保护：旧实现 ``if not disk_rule.is_enable:`` 判断的是绑定方法
        本身（恒为真），被禁用的磁盘规则照样告警。
        """
        from src.apps.node_manager.node_client import telemetry

        evaluated = []

        class EnabledRule:
            device = "/dev/sda1"
            threshold = 50

            def is_enable(self):
                evaluated.append(self.device)
                return False

        consumer = MagicMock()
        consumer._node_client__alarm = True
        consumer._node_client__node_uuid = "node-a"
        consumer._node_client__alarm_setting = MagicMock(
            cpu=MagicMock(is_enable=lambda: False),
            memory=MagicMock(is_enable=lambda: False),
            network=MagicMock(is_enable=lambda: False),
            disk=[EnabledRule()],
        )
        consumer._node_client__alarm_status = {
            "cpu": {"event_start_time": None, "event_end_time": None, "event": None},
            "memory": {"event_start_time": None, "event_end_time": None, "event": None},
            "network": {
                "send": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
                "recv": {"alerted": False, "event_start_time": None, "event_end_time": None, "event": None},
            },
            "disk": {},
        }
        payload = {
            "cpu": {"usage": 0},
            "memory": {"used": 0},
            "disk": {"partition_list": [{"device": "/dev/sda1", "used": 99, "total": 100}]},
            "network": {"io": {"_all": {"bytes_sent": 0, "bytes_recv": 0}}},
        }

        with patch.object(telemetry, "disk_send_alarm_event", new=AsyncMock()) as disk_alarm, \
                patch.object(telemetry.screenUtil, "new_alarming"):
            asyncio.run(telemetry.handle_alarm_event(consumer, payload))

        self.assertEqual(evaluated, ["/dev/sda1"])
        disk_alarm.assert_not_awaited()

    def test_general_alarm_recovery_closes_event_even_without_notification(self):
        """恢复时事件必须关闭，不得以"是否成功通知"为前提。

        回归保护：旧实现用 alerted 门控关闭，无节点组的节点通知发不出去，
        事件永久停留在打开状态并持续计入活跃告警。
        """
        from src.apps.node_manager.node_client import telemetry

        consumer = MagicMock()
        consumer._node_client__node_uuid = "node-a"
        node = MagicMock()
        node.name = "node-a"
        consumer._node_client__node = node
        consumer._node_client__alarm_setting = MagicMock(delay_seconds=0, interval=60)
        event = MagicMock()
        consumer._node_client__alarm_status = {
            "cpu": {
                "alerted": False,
                "event_start_time": time.time() - 3600,
                "event_end_time": time.time(),
                "event": event,
            },
        }

        with patch.object(telemetry, "createEvent", new=AsyncMock()) as create_event, \
                patch.object(telemetry, "stopEvent", new=AsyncMock()) as stop_event, \
                patch.object(telemetry, "createPhase", new=AsyncMock()), \
                patch("src.apps.group.manager.models.NodeGroupMembership") as membership_cls, \
                patch.object(telemetry, "send_email", new=AsyncMock()):
            membership_cls.objects.filter.return_value.select_related.return_value.first.return_value = None
            asyncio.run(telemetry.general_send_alarm_event(consumer, "cpu", end=True))

        stop_event.assert_awaited_once_with(event)
        create_event.assert_not_awaited()
        status = consumer._node_client__alarm_status["cpu"]
        # 事件引用必须清空，否则下一次异常会复用已关闭的事件。
        self.assertIsNone(status["event"])
        self.assertIsNone(status["event_start_time"])
        # event_end_time 保留作为冷却基准。
        self.assertIsNotNone(status["event_end_time"])

    def test_general_alarm_after_recovery_creates_new_event(self):
        """恢复后再次异常必须新建事件，而不是复用已关闭的事件。

        直接调用 general_send_alarm_event，start_time 模拟
        handle_alarm_event 在触发分支里先行写入的行为。
        """
        from src.apps.node_manager.node_client import telemetry

        consumer = MagicMock()
        consumer._node_client__node_uuid = "node-a"
        node = MagicMock()
        node.name = "node-a"
        consumer._node_client__node = node
        consumer._node_client__alarm_setting = MagicMock(delay_seconds=0, interval=0)
        # 恢复后的残留状态：事件引用已清空，冷却基准保留。
        consumer._node_client__alarm_status = {
            "cpu": {
                "alerted": False,
                "event_start_time": time.time(),
                "event_end_time": time.time() - 3600,
                "event": None,
            },
        }
        new_event = MagicMock()

        with patch.object(telemetry, "createEvent", new=AsyncMock(return_value=new_event)) as create_event, \
                patch.object(telemetry, "stopEvent", new=AsyncMock()), \
                patch.object(telemetry, "createPhase", new=AsyncMock()) as create_phase, \
                patch("src.apps.group.manager.models.NodeGroupMembership") as membership_cls, \
                patch.object(telemetry, "send_email", new=AsyncMock()):
            membership_cls.objects.filter.return_value.select_related.return_value.first.return_value = None
            asyncio.run(telemetry.general_send_alarm_event(consumer, "cpu", value=95))

        create_event.assert_awaited_once()
        self.assertIs(consumer._node_client__alarm_status["cpu"]["event"], new_event)
        create_phase.assert_not_awaited()

    def test_general_alarm_phase_not_repeated_for_unchanged_value(self):
        """告警值不变时不得重复写阶段。

        回归保护：遥测默认 3 秒一轮，旧实现每轮都 createPhase，把事件阶段
        刷成与采集同频的噪声。
        """
        from src.apps.node_manager.node_client import telemetry

        consumer = MagicMock()
        consumer._node_client__node_uuid = "node-a"
        node = MagicMock()
        node.name = "node-a"
        consumer._node_client__node = node
        consumer._node_client__alarm_setting = MagicMock(delay_seconds=0, interval=0)
        event = MagicMock()
        consumer._node_client__alarm_status = {
            "cpu": {
                "alerted": True,
                "event_start_time": time.time() - 3600,
                "event_end_time": None,
                "event": event,
            },
        }

        with patch.object(telemetry, "createEvent", new=AsyncMock()), \
                patch.object(telemetry, "createPhase", new=AsyncMock()) as create_phase, \
                patch("src.apps.group.manager.models.NodeGroupMembership") as membership_cls, \
                patch.object(telemetry, "send_email", new=AsyncMock()):
            membership_cls.objects.filter.return_value.select_related.return_value.first.return_value = None
            asyncio.run(telemetry.general_send_alarm_event(consumer, "cpu", value=95))
            asyncio.run(telemetry.general_send_alarm_event(consumer, "cpu", value=95))
            # 值变化后应再写一条阶段；必须在 patch 上下文内执行。
            asyncio.run(telemetry.general_send_alarm_event(consumer, "cpu", value=97))

        self.assertEqual(create_phase.await_count, 2)


class SanitizeProcessListTest(TestCase):
    """进程列表清理测试"""

    def test_sanitize_process_list_handles_empty(self):
        """sanitize_process_list 处理空列表"""
        from src.apps.node_manager.node_client.runtime import sanitize_process_list
        result = sanitize_process_list([])
        self.assertEqual(result, [])

    def test_sanitize_process_list_handles_none(self):
        """sanitize_process_list 处理 None"""
        from src.apps.node_manager.node_client.runtime import sanitize_process_list
        result = sanitize_process_list(None)
        self.assertIn(result, ([], None))


class NodeInitConfigTest(TestCase):
    """NODE_INIT_CONFIG 配置包测试"""

    def test_node_init_config_is_dict(self):
        """NODE_INIT_CONFIG action 名称是字符串"""
        from src.apps.node_manager.protocol import NODE_INIT_CONFIG
        self.assertIsInstance(NODE_INIT_CONFIG, str)


class AlarmStatePersistenceTest(TransactionTestCase):
    """阈值告警状态的数据库镜像：重连恢复、变更才落库、reload 清理。

    部署前的旧实现把告警状态放在连接内存里，节点重连或进程重启会丢失
    事件链接、已通知标记与冷却基准——进行中的告警要么重复通知，要么
    永久停留在打开状态。镜像表让连接生命周期不再影响告警生命周期。

    用 TransactionTestCase：被测代码经 sync_to_async 在独立线程访问数据库，
    TestCase 的包裹事务会持有 SQLite 写锁导致线程连接写失败。
    """

    def _node(self) -> None:
        from src.apps.node_manager.models import Node

        return Node.objects.create(
            name=f"alarm-node-{uuid.uuid4().hex[:6]}",
            token_hash=f"hash_{uuid.uuid4().hex[:8]}",
            token_salt=f"salt_{uuid.uuid4().hex[:8]}",
        )

    def _setting(self, node, *, enable: bool = True):
        from src.apps.node_manager.models import Node_AlarmSetting

        # 告警规则全部是 Node_AlarmSetting 的嵌套模型类。
        network_rule = Node_AlarmSetting.NetworkAlarmRule.objects.create(
            module="Network", send_threshold=0, receive_threshold=0,
        )
        setting = Node_AlarmSetting.objects.create(
            node=node, network_rule=network_rule, enable=enable,
            delay_seconds=0, interval=60,
        )
        cpu_rule = Node_AlarmSetting.GeneralAlarmRule.objects.create(module="CPU", enable=True, threshold=80)
        setting.general_rules.add(cpu_rule)
        return setting

    def _consumer(self, node):
        from types import SimpleNamespace

        return SimpleNamespace(
            _node_client__node=node,
            _node_client__node_uuid=str(node.uuid),
            _node_client__alarm=False,
            _node_client__alarm_status=None,
            _node_client__node_base_info=SimpleNamespace(memory_total=1024 ** 3),
        )

    def _payload(self, *, cpu_usage: int):
        return {
            "cpu": {"usage": cpu_usage},
            "memory": {"used": 0},
            "disk": {"partition_list": []},
            "network": {"io": {"_all": {"bytes_sent": 0, "bytes_recv": 0}}},
        }

    def _run_handle(self, consumer, payload):
        from src.apps.node_manager.node_client import telemetry

        with patch.object(telemetry, "screenUtil", new=MagicMock()):
            asyncio.run(telemetry.handle_alarm_event(consumer, payload))

    def test_load_alarm_setting_hydrates_persisted_state_and_closes_legacy_events(self):
        """重连时从镜像恢复进行中的告警，并关闭部署前遗留的未跟踪事件。"""
        from src.apps.node_manager.models import NodeAlarmState, Node_Event
        from src.apps.node_manager.node_client import telemetry

        node = self._node()
        self._setting(node)
        tracked_event = Node_Event.objects.create(
            node=node, type="cpu占用率超过告警阈值", description="告警值95%", level="Warning",
        )
        legacy_event = Node_Event.objects.create(
            node=node, type="内存占用率超过告警阈值", description="遗留", level="Warning",
        )
        started = timezone.now() - timezone.timedelta(hours=1)
        NodeAlarmState.objects.create(
            node=node, channel="cpu", alerted=True, event=tracked_event,
            event_start_at=started,
        )

        consumer = self._consumer(node)
        asyncio.run(telemetry.load_alarm_setting(consumer))

        self.assertTrue(consumer._node_client__alarm)
        cpu = consumer._node_client__alarm_status["cpu"]
        self.assertEqual(cpu["event"].pk, tracked_event.pk)
        self.assertTrue(cpu["alerted"])
        self.assertIsNotNone(cpu["event_start_time"])
        # 遗留事件被补上结束时间；被跟踪的事件保持打开。
        legacy_event.refresh_from_db()
        tracked_event.refresh_from_db()
        self.assertIsNotNone(legacy_event.end_time)
        self.assertIsNone(tracked_event.end_time)
        # 基线已初始化，后续未变化的状态不会重复落库。
        self.assertIn("cpu", consumer._node_client__alarm_synced)

    def test_reconnect_mid_breach_reuses_linked_event_instead_of_creating_new(self):
        """重连后持续异常必须复用链接的事件，恢复时关闭的也是它。"""
        from src.apps.node_manager.models import NodeAlarmState, Node_Event
        from src.apps.node_manager.node_client import telemetry

        node = self._node()
        self._setting(node)
        tracked_event = Node_Event.objects.create(
            node=node, type="cpu占用率超过告警阈值", description="告警值95%", level="Warning",
        )
        started = timezone.now() - timezone.timedelta(hours=1)
        NodeAlarmState.objects.create(
            node=node, channel="cpu", alerted=True, event=tracked_event,
            event_start_at=started,
        )
        consumer = self._consumer(node)
        asyncio.run(telemetry.load_alarm_setting(consumer))

        # 持续异常：事件已存在 → 只追加阶段，不新建。
        self._run_handle(consumer, self._payload(cpu_usage=95))
        self.assertEqual(Node_Event.objects.filter(node=node).count(), 1)

        # 恢复：关闭的必须是链接的那个事件。
        self._run_handle(consumer, self._payload(cpu_usage=10))
        tracked_event.refresh_from_db()
        self.assertIsNotNone(tracked_event.end_time)
        state = NodeAlarmState.objects.get(node=node, channel="cpu")
        self.assertIsNone(state.event)
        self.assertIsNone(state.event_start_at)
        self.assertIsNotNone(state.event_end_at)

    def test_persist_writes_only_changed_channels(self):
        """状态未变化时不得重复落库。

        回归保护：评估热路径每 3 秒一轮，无条件写穿会把镜像表变成与采集
        同频的写入源。
        """
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        from src.apps.node_manager.models import NodeAlarmState
        from src.apps.node_manager.node_client import telemetry

        node = self._node()
        self._setting(node)
        consumer = self._consumer(node)
        asyncio.run(telemetry.load_alarm_setting(consumer))

        self._run_handle(consumer, self._payload(cpu_usage=95))
        self.assertTrue(NodeAlarmState.objects.filter(node=node, channel="cpu").exists())

        # 第二轮：事件已存在 → 追加阶段（值变化）→ 仍会落库一次。
        self._run_handle(consumer, self._payload(cpu_usage=95))
        # 第三轮：值不变 → 不产生任何 node_alarm_states 读写。
        with CaptureQueriesContext(connection) as ctx:
            self._run_handle(consumer, self._payload(cpu_usage=95))
        mirror_queries = [q for q in ctx.captured_queries if "node_alarm_states" in q["sql"]]
        self.assertEqual(mirror_queries, [], f"未变化时不应写镜像表: {mirror_queries}")

    def test_reload_alarm_setting_clears_persisted_state(self):
        """阈值变更后全部停止并清空镜像，旧的冷却基准不再适用。"""
        from src.apps.node_manager.models import NodeAlarmState, Node_Event
        from src.apps.node_manager.node_client import telemetry

        node = self._node()
        self._setting(node)
        tracked_event = Node_Event.objects.create(
            node=node, type="cpu占用率超过告警阈值", description="告警值95%", level="Warning",
        )
        NodeAlarmState.objects.create(
            node=node, channel="cpu", alerted=True, event=tracked_event,
            event_start_at=timezone.now() - timezone.timedelta(hours=1),
        )
        consumer = self._consumer(node)
        asyncio.run(telemetry.load_alarm_setting(consumer))

        asyncio.run(telemetry.reload_alarm_setting(consumer, None))

        self.assertEqual(NodeAlarmState.objects.filter(node=node).count(), 0)
        tracked_event.refresh_from_db()
        self.assertIsNotNone(tracked_event.end_time)

    def test_disable_alarm_clears_persisted_state(self):
        """告警总开关关闭时清空镜像并关闭进行中的事件。"""
        from src.apps.node_manager.models import NodeAlarmState, Node_Event
        from src.apps.node_manager.node_client import telemetry

        node = self._node()
        self._setting(node, enable=False)
        tracked_event = Node_Event.objects.create(
            node=node, type="cpu占用率超过告警阈值", description="告警值95%", level="Warning",
        )
        NodeAlarmState.objects.create(
            node=node, channel="cpu", alerted=True, event=tracked_event,
            event_start_at=timezone.now() - timezone.timedelta(hours=1),
        )
        consumer = self._consumer(node)

        asyncio.run(telemetry.load_alarm_setting(consumer))

        self.assertFalse(consumer._node_client__alarm)
        self.assertEqual(NodeAlarmState.objects.filter(node=node).count(), 0)
        tracked_event.refresh_from_db()
        self.assertIsNotNone(tracked_event.end_time)
