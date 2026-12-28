"""node.alarm / node.alarm_resolved 事件派生单测。

验证 ``gateway_presence_handlers.handle_node_alarm_transition``：
1. 首次触发告警创建活动 ``Node_Event`` 并发布 ``node.alarm``；
2. 活动期内再次触发仅追加阶段记录；
3. 恢复事件关闭活动 ``Node_Event`` 并发布 ``node.alarm_resolved``；
4. 无活动事件时的重复恢复信号静默跳过。
"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.models import Node_Event
from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_alarm_transition
from src.apps.plugin.core.event_bus import Event, EventBus
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class AlarmEventDerivationTests(BaseTestCase):
    """验证 node.alarm / node.alarm_resolved 事件派生与活动事件状态流转。"""

    def _capture(self, names: list[str]) -> dict[str, list[dict]]:
        """订阅指定事件名并捕获各事件发布的数据副本。

        Args:
            names: 需要订阅的事件名称列表。

        Returns:
            事件名到已捕获数据字典列表的映射。
        """
        captured: dict[str, list[dict]] = {name: [] for name in names}
        bus = EventBus()

        def make_handler(name: str):
            """为指定事件名构造捕获闭包。"""
            def handler(event: Event) -> None:
                """把事件数据副本追加到捕获容器。"""
                captured[name].append(dict(event.data))
            return handler

        for name in names:
            bus.subscribe(name, f"cap-{name}", make_handler(name))
        return captured

    def tearDown(self):
        """清空事件总线订阅者，避免测试间相互干扰。"""
        EventBus()._subscribers.clear()
        super().tearDown()

    def test_trigger_and_resolve_publish_events_and_update_db(self) -> None:
        """首次触发告警发布 node.alarm 并创建活动事件，恢复时发布 node.alarm_resolved 并关闭活动事件。"""
        node = self.create_node("alarm-node-a")
        captured = self._capture(["node.alarm", "node.alarm_resolved"])

        with self.captureOnCommitCallbacks(execute=True):
            handle_node_alarm_transition(
                str(node.uuid),
                {"channel": "cpu", "active": True, "value": 95, "threshold": 80},
            )

        self.assertEqual(len(captured["node.alarm"]), 1)
        self.assertEqual(captured["node.alarm"][0]["channel"], "cpu")
        self.assertEqual(captured["node.alarm"][0]["value"], 95)
        self.assertEqual(captured["node.alarm_resolved"], [])
        self.assertEqual(Node_Event.objects.filter(node=node, end_time__isnull=True).count(), 1)

        with self.captureOnCommitCallbacks(execute=True):
            handle_node_alarm_transition(
                str(node.uuid),
                {"channel": "cpu", "active": False, "value": 45, "threshold": 80},
            )

        self.assertEqual(len(captured["node.alarm_resolved"]), 1)
        self.assertEqual(captured["node.alarm_resolved"][0]["channel"], "cpu")
        self.assertEqual(Node_Event.objects.filter(node=node, end_time__isnull=True).count(), 0)

    def test_resolve_without_open_event_is_noop(self) -> None:
        """无活动告警事件时收到恢复信号应静默跳过，不发布任何事件。"""
        node = self.create_node("alarm-node-b")
        captured = self._capture(["node.alarm", "node.alarm_resolved"])

        with self.captureOnCommitCallbacks(execute=True):
            handle_node_alarm_transition(
                str(node.uuid),
                {"channel": "memory", "active": False, "value": 40, "threshold": 85},
            )

        self.assertEqual(captured["node.alarm"], [])
        self.assertEqual(captured["node.alarm_resolved"], [])

    def test_email_failure_does_not_block_alarm_event_publish(self) -> None:
        """邮件发送失败不应阻断 node.alarm 事件发布。"""
        node = self.create_node("alarm-node-c")
        group = self.create_group("alarm-group")
        from src.apps.group.manager.models import NodeGroupMembership
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        captured = self._capture(["node.alarm"])

        with self.captureOnCommitCallbacks(execute=True), \
                patch("src.apps.message.api.message.send_email", side_effect=RuntimeError("smtp down")):
            handle_node_alarm_transition(
                str(node.uuid),
                {"channel": "cpu", "active": True, "value": 98, "threshold": 90},
            )

        self.assertEqual(len(captured["node.alarm"]), 1)
