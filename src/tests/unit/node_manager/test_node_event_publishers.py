"""批次 4 宿主事件发布点 helper 单测（DB-free）。

覆盖各 app 的发布 helper 走真实 EventBus 订阅链路 + 契约校验 + 非阻断
以及 mask 矩阵在真实事件载荷上的行为（token/password 外泄回归）。
高频遥测（``node.usage_updated``）已迁往 Go 网关直写。
"""
from __future__ import annotations

from types import SimpleNamespace

import pytest

from src.apps.core.events.host_publish import host_publish_plugin_event
from src.apps.plugin.core.event_bus import Event, EventBus


@pytest.fixture(autouse=True)
def _reset_bus():
    """每个用例结束后清空事件总线订阅者。"""
    bus = EventBus()
    yield
    bus._subscribers.clear()


def _capture_events(names: list[str]) -> dict[str, list[dict]]:
    """订阅指定事件名并捕获发布的数据副本。

    Args:
        names: 需要订阅的事件名称列表。

    Returns:
        事件名到已捕获数据字典列表的映射。
    """
    captured: dict[str, list[dict]] = {name: [] for name in names}

    def make_handler(name: str):
        """为指定事件名构造捕获处理器。"""
        def handler(event: Event) -> None:
            """把事件数据副本追加到对应事件的捕获列表。"""
            captured[name].append(dict(event.data))
        return handler

    for name in names:
        EventBus().subscribe(name, "capture", make_handler(name))
    return captured


class TestHelperMaskAndDelivery:
    """验证宿主事件发布 helper 的脱敏、契约校验与投递行为。"""

    def test_auth_publish_user_event_masks_tokens(self):
        """user_* helper 的敏感字段防护：载荷携带 token/password 时不裸传。"""
        from src.apps.auth.api.auth.user_auth_drf import _publish_user_event

        captured = _capture_events(["user.login"])
        _publish_user_event("user.login", {
            "user_id": 1, "userName": "bob", "ip": "1.1.1.1",
            "access_token": "eyJhbGciOi.HS256.sig",
        })
        assert len(captured["user.login"]) == 1
        data = captured["user.login"][0]
        assert data["access_token"] != "eyJhbGciOi.HS256.sig"
        assert set(data) >= {"user_id", "userName", "ip", "access_token"}

    def test_user_manager_publish_user_event(self):
        """user_manager 的用户更新与禁用事件应正常发布。"""
        from src.apps.user_manager.api.user_manager import _publish_user_event

        captured = _capture_events(["user.updated", "user.disabled"])
        _publish_user_event("user.updated", {"user_id": 9, "userName": "c", "roleId": 2, "disable": False})
        _publish_user_event("user.disabled", {"user_id": 9, "userName": "c"})
        assert captured["user.updated"] and captured["user.disabled"]

    def test_helper_type_error_must_not_contaminate_event_bus(self):
        """契约外的打错名不得被放上总线（非阻断设计：只告警、不投递）。"""
        from src.apps.group.playbook.services.playbook_runner import _publish_playbook_plugin_event
        from src.apps.plugin.core.event_bus import EventBus

        captured = EventBus()
        received: list[dict] = []
        captured.subscribe("playbook.bogus_run", "capture", lambda e: received.append(dict(e.data)))
        _publish_playbook_plugin_event("playbook.bogus_run", {"x": 1})
        assert received == [], "非契约内事件名不得投递到总线"
        captured.unsubscribe_all("capture")

    def test_drift_helper_delivers_all_lifecycle_events(self):
        """漂移检测 helper 应投递 finding 与 complete 两个生命周期事件。"""
        from src.apps.group.drift.services.drift_service import _publish_drift_event

        captured = _capture_events(["drift.finding", "drift.complete"])
        _publish_drift_event("drift.finding", {"run_uuid": "r1", "node_uuid": "n1", "probe_uuid": "p1", "severity": "High"})
        _publish_drift_event("drift.complete", {"run_uuid": "r1", "total_findings": 2, "drifted_nodes": 1, "total_nodes": 4})
        assert captured["drift.finding"][0]["severity"] == "High"
        assert captured["drift.complete"][0]["total_nodes"] == 4

    def test_file_dist_helper_and_dispatcher_helper(self):
        """任务调度与文件分发 helper 的事件应全部投递且各一条。"""
        from src.apps.group.commandExecution.services.dispatcher import _publish_task_plugin_event
        from src.apps.group.file_send.services.file_send_service_v2 import _publish_file_dist_event

        captured = _capture_events(["task.started", "task.failed",
                                    "file_distribution.before_deploy", "file_distribution.complete"])
        _publish_task_plugin_event("task.started", {"task_uuid": "t1", "group_id": 3, "phase": "running"})
        _publish_task_plugin_event("task.failed", {"task_uuid": "t1", "failed": 2})
        _publish_file_dist_event("file_distribution.before_deploy", {"task_uuid": "d1", "group_id": 3})
        _publish_file_dist_event("file_distribution.complete", {"task_uuid": "d1", "status": "completed"})
        assert len(captured) == 4 and all(len(v) == 1 for v in captured.values())

    def test_host_publish_payload_preserves_uuid_strings(self):
        """UUID 字符串必须原样传给订阅者（不被 int() 化/截断）。"""
        cap = _capture_events(["terminal.session_created"])
        host_publish_plugin_event("terminal.session_created", {
            "node_uuid": "a" * 32, "session_id": "b" * 32, "sender": "ch-1",
        })
        assert cap["terminal.session_created"][0]["session_id"] == "b" * 32
