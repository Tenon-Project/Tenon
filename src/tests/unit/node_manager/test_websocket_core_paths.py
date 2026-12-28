"""核心网关事件处理、异步载荷分发与快照构造单元测试（替代旧 WS 核心路径测试）。"""
from __future__ import annotations

import uuid
from types import MappingProxyType
from unittest.mock import MagicMock, patch

from django.test import TestCase, override_settings

from src.apps.node_manager.models import Node, Node_AlarmSetting, Node_BaseInfo, Node_Event
from src.apps.node_manager.services.telemetry_schemas import parse_telemetry_payload
from src.apps.node_manager.utils.node_cache import (
    build_alarm_rule_snapshot,
    build_node_init_config_dict,
)
from src.apps.node_manager.workers.gateway_async_handlers import (
    ASYNC_PAYLOAD_HANDLERS,
    dispatch_async_node_event,
)
from src.apps.node_manager.workers.gateway_events import GATEWAY_EVENT_HANDLERS
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_alarm_transition


class GatewayRegistryContractTest(TestCase):
    """网关事件与异步载荷处理器冻结注册表完整性测试。"""

    def test_gateway_event_handlers_frozen_and_complete(self):
        """网关事件处理器注册表为冻结映射且覆盖全部事件名。"""
        self.assertIsInstance(GATEWAY_EVENT_HANDLERS, MappingProxyType)
        for event_name in (
            "node.online",
            "node.offline",
            "node.inventory_reported",
            "node.alarm.transition",
            "terminal.session_created",
            "terminal.session_closed",
            "terminal.command_blocked",
            "node.async_event",
        ):
            self.assertIn(event_name, GATEWAY_EVENT_HANDLERS)
            self.assertTrue(callable(GATEWAY_EVENT_HANDLERS[event_name]))

    def test_async_payload_handlers_frozen_and_complete(self):
        """异步载荷处理器注册表为冻结映射且覆盖全部子类型。"""
        self.assertIsInstance(ASYNC_PAYLOAD_HANDLERS, MappingProxyType)
        for subtype in (
            "system_maintenance_progress",
            "system_maintenance_result",
            "upgrade_status",
            "deploy_bundle_progress",
            "deploy_bundle_complete",
            "file_download_result",
            "task_process",
            "shell_single_output",
            "shell_single_completed",
            "command_async_output",
            "artifact_upload_result",
            "plugin_runtime_log",
            "node_message",
            "action_failed",
            "system_operation_result",
            "remote_desktop_status",
            "plugin_lifecycle",
            "drift_probe_result",
        ):
            self.assertIn(subtype, ASYNC_PAYLOAD_HANDLERS)
            self.assertTrue(callable(ASYNC_PAYLOAD_HANDLERS[subtype]))


class TelemetryValidationTest(TestCase):
    """遥测数据契约校验测试。"""

    def test_parse_telemetry_payload_rejects_empty_and_none(self):
        """空字典与 None 载荷均被校验拒绝。"""
        _, err_empty = parse_telemetry_payload({})
        _, err_none = parse_telemetry_payload(None)
        self.assertTrue(err_empty)
        self.assertTrue(err_none)

    def test_parse_telemetry_payload_accepts_valid_sample(self):
        """完整合法的遥测样本通过校验且无错误。"""
        data = {
            "cpu": {"usage": 50.0, "core_usage": [50.0, 60.0]},
            "memory": {"total": 8_000_000_000, "used": 4_000_000_000},
            "swap": {"total": 0, "used": 0},
            "disk": {
                "partition_list": [
                    {
                        "device": "/dev/sda1",
                        "mount_point": "/",
                        "fs_type": "ext4",
                        "total": 100,
                        "used": 50,
                    }
                ],
                "io": {"read_bytes": 0, "write_bytes": 0},
            },
            "network": {"io": {"eth0": {"bytes_sent": 10, "bytes_recv": 20}}},
            "loadavg": [0.5, 0.6, 0.7],
        }
        parsed, errors = parse_telemetry_payload(data)
        self.assertEqual(errors, [])
        self.assertIsNotNone(parsed)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class NodeGatewaySnapshotTest(TestCase):
    """节点告警规则与 init_config 快照构建测试。"""

    def _create_node(self) -> Node:
        """创建带随机标识的测试节点。"""
        return Node.objects.create(
            name=f"snap-node-{uuid.uuid4().hex[:6]}",
            token_hash=f"hash_{uuid.uuid4().hex[:8]}",
            token_salt=f"salt_{uuid.uuid4().hex[:8]}",
        )

    def test_build_alarm_rule_snapshot_includes_thresholds(self):
        """告警规则快照包含各通道开关与阈值及内存总量。"""
        node = self._create_node()
        Node_BaseInfo.objects.create(node=node, memory_total=2 * 1024**3)
        net_rule = Node_AlarmSetting.NetworkAlarmRule.objects.create(
            module="Network", enable=True, send_threshold=100, receive_threshold=200,
        )
        setting = Node_AlarmSetting.objects.create(
            node=node, network_rule=net_rule, enable=True, delay_seconds=10, interval=60,
        )
        cpu_rule = Node_AlarmSetting.GeneralAlarmRule.objects.create(
            module="CPU", enable=True, threshold=85,
        )
        setting.general_rules.add(cpu_rule)

        snapshot = build_alarm_rule_snapshot(str(node.uuid))
        self.assertTrue(snapshot["enable"])
        self.assertEqual(snapshot["delay_seconds"], 10)
        self.assertTrue(snapshot["cpu"]["enable"])
        self.assertEqual(snapshot["cpu"]["threshold"], 85.0)
        self.assertEqual(snapshot["memory"]["memory_total"], 2 * 1024**3)
        self.assertTrue(snapshot["network"]["enable"])

    def test_build_node_init_config_dict_structure(self):
        """init_config 快照包含心跳、上报间隔、命令策略与任务列表。"""
        node = self._create_node()
        with patch(
            "src.apps.group.group_task.api.group_task.by_node_uuid_get_task",
            return_value=[
                {
                    "uuid": str(uuid.uuid4()),
                    "name": "daily-check",
                    "type": "shell",
                    "exec_path": "",
                    "shell": "echo ok",
                    "time": 60,
                    "week": [1, 2],
                    "exec_count": 0,
                    "count": 1,
                }
            ],
        ):
            cfg = build_node_init_config_dict(str(node.uuid))

        self.assertIn("heartbeat_time", cfg)
        self.assertIn("upload_data_interval", cfg)
        self.assertIn("command_policy", cfg)
        self.assertEqual(len(cfg["tasks"]), 1)
        self.assertEqual(cfg["tasks"][0]["name"], "daily-check")


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class GatewayAlarmTransitionTest(TestCase):
    """网关告警状态跃迁持久化与恢复事件关闭测试。"""

    def test_alarm_trigger_append_phase_and_recovery_lifecycle(self):
        """告警触发建活动事件、持续触发只追加阶段、恢复关闭事件。"""
        node = Node.objects.create(
            name=f"alarm-node-{uuid.uuid4().hex[:6]}",
            token_hash=f"hash_{uuid.uuid4().hex[:8]}",
            token_salt=f"salt_{uuid.uuid4().hex[:8]}",
        )
        node_uuid = str(node.uuid)

        with patch("src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event") as pub_evt, \
                patch("src.apps.screen.utils.screenUtil.remove_alarming") as remove_alarm, \
                self.captureOnCommitCallbacks(execute=True):
            handle_node_alarm_transition(node_uuid, {
                "channel": "cpu",
                "active": True,
                "value": 92.5,
                "threshold": 80.0,
            })

        self.assertEqual(Node_Event.objects.filter(node=node, end_time=None).count(), 1)
        pub_evt.assert_called_once()
        self.assertEqual(pub_evt.call_args.args[0], "node.alarm")
        remove_alarm.assert_not_called()

        # 持续触发 → 只追加阶段，不新建事件
        with patch("src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event"), \
                self.captureOnCommitCallbacks(execute=True):
            handle_node_alarm_transition(node_uuid, {
                "channel": "cpu",
                "active": True,
                "value": 96.0,
                "threshold": 80.0,
            })

        events = list(Node_Event.objects.filter(node=node))
        self.assertEqual(len(events), 1)
        self.assertEqual(events[0].phase.count(), 1)

        # 恢复 → 关闭事件且通知屏显移除告警
        with patch("src.apps.node_manager.workers.gateway_presence_handlers._publish_plugin_event") as pub_rec, \
                patch("src.apps.screen.utils.screenUtil.remove_alarming") as remove_rec, \
                self.captureOnCommitCallbacks(execute=True):
            handle_node_alarm_transition(node_uuid, {
                "channel": "cpu",
                "active": False,
                "value": 25.0,
                "threshold": 80.0,
            })

        events[0].refresh_from_db()
        self.assertIsNotNone(events[0].end_time)
        remove_rec.assert_called_once_with(node_uuid)
        pub_rec.assert_called_once()
        self.assertEqual(pub_rec.call_args.args[0], "node.alarm_resolved")


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class GatewayAsyncEventHandlersTest(TestCase):
    """AsyncNodeEvent 子类型 O(1) 分派行为测试。"""

    def test_upgrade_status_dispatches_to_agent_upgrade_service(self):
        """upgrade_status 子类型分派到 Agent 升级服务。"""
        with patch("src.apps.node_manager.services.agent_upgrade.AgentUpgradeService.handle_node_event") as handle_evt:
            dispatched = dispatch_async_node_event("node-u", {
                "payload_kind": "upgrade_status",
                "upgrade_status": {"phase": "downloading", "progress": 50},
            })
        self.assertTrue(dispatched)
        handle_evt.assert_called_once_with("node-u", {"phase": "downloading", "progress": 50}, "downloading")

    def test_action_failed_resolves_pending_result(self):
        """action_failed 子类型以失败结果核销待处理请求。"""
        with patch("src.apps.core.realtime.pending_result.pending_result_store.resolve") as resolve_fn:
            dispatched = dispatch_async_node_event("node-f", {
                "payload_kind": "action_failed",
                "action_failed": {
                    "request_id": "req-123",
                    "action": "docker:pull",
                    "error": "boom",
                    "error_code": "PULL_FAILED",
                },
            })
        self.assertTrue(dispatched)
        resolve_fn.assert_called_once_with("req-123", {
            "ok": False,
            "error": "boom",
            "error_code": "PULL_FAILED",
        })

    def test_drift_probe_result_routes_baseline_and_drift(self):
        """drift_probe_result 按 request_type 分别路由基线与漂移服务。"""
        node = Node.objects.create(
            name=f"drift-node-{uuid.uuid4().hex[:6]}",
            token_hash=f"hash_{uuid.uuid4().hex[:8]}",
            token_salt=f"salt_{uuid.uuid4().hex[:8]}",
        )
        node_uuid = str(node.uuid)

        with patch("src.apps.group.drift.services.baseline_service.BaselineService.process_baseline_result") as base_fn:
            ok_base = dispatch_async_node_event(node_uuid, {
                "payload_kind": "drift_probe_result",
                "drift_probe_result": {
                    "request_type": "baseline",
                    "run_uuid": "run-base-1",
                    "results": [{"actual_value": "abc"}],
                },
            })
        self.assertTrue(ok_base)
        base_fn.assert_called_once_with(
            request_id="run-base-1",
            node_uuid=node_uuid,
            value="abc",
            verified_node=node,
        )

        with patch("src.apps.group.drift.services.drift_service.DriftService.process_result") as drift_fn:
            ok_drift = dispatch_async_node_event(node_uuid, {
                "payload_kind": "drift_probe_result",
                "drift_probe_result": {
                    "request_type": "drift",
                    "run_uuid": "run-drift-1",
                    "results": [{"item": "sysctl"}],
                },
            })
        self.assertTrue(ok_drift)
        drift_fn.assert_called_once_with(
            run_uuid="run-drift-1",
            node_uuid=node_uuid,
            results=[{"item": "sysctl"}],
            verified_node=node,
        )
