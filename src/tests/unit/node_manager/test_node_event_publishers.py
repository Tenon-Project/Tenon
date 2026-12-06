"""批次 4 宿主事件发布点 helper 单测（DB-free）。

覆盖各发布点封装的实际行为：
- node.usage_updated 指纹/节流逻辑（高频遥测必须有界）；
- 各 app 的发布 helper 走真实 EventBus 订阅链路 + 契约校验 + 非阻断；
- mask 矩阵在真实事件载荷上的行为（token/password 外泄回归）。

持有性/时序类行为（on_commit 发布、事务内点）由对应 app 的
集成测试与 tests/domain/test_event_name_contract.py 覆盖。
"""
from __future__ import annotations

import time
from types import SimpleNamespace

import pytest
from django.core.cache import cache

from src.apps.core.events.host_publish import host_publish_plugin_event
from src.apps.plugin.core.event_bus import Event, EventBus


@pytest.fixture(autouse=True)
def _reset_bus():
    bus = EventBus()
    yield
    bus._subscribers.clear()


def _base_usage() -> dict:
    """一帧最小合法 usage 载荷（validate_running_data 所需结构子集）。"""
    return {
        "cpu": {"usage": 52.0, "core_usage": [50.0, 54.0]},
        "memory": {"used": 2147483648},
        "swap": {"used": 0},
        "disk": {"io": {"read_bytes": 10485760, "write_bytes": 0}, "partition_list": []},
        "network": {"io": {"_all": {"bytes_sent": 0, "bytes_recv": 0}}},
        "loadavg": [1.5, 1.2, 1.0],
    }


class _FakeConsumer:
    _node_client__node_uuid = "node-evt"
    _node_client__node_base_info = SimpleNamespace(memory_total=8 * 1024**3)


class TestUsageFingerprint:
    def test_invalid_shape_returns_none(self):
        from src.apps.node_manager.node_client import runtime

        assert runtime._usage_fingerprint(None, 0) is None
        assert runtime._usage_fingerprint({}, None) is None
        assert runtime._usage_fingerprint({"cpu": "bad"}, None) is None

    def test_equal_data_same_fingerprint(self):
        from src.apps.node_manager.node_client import runtime

        total = 8 * 1024**3
        assert runtime._usage_fingerprint(_base_usage(), total) == runtime._usage_fingerprint(_base_usage(), total)

    def test_micro_jitter_below_step_is_collapsed(self):
        """低于取整档的抖动应归并（同指纹，不触发广播）。"""
        from src.apps.node_manager.node_client import runtime

        total = 8 * 1024**3
        a = _base_usage()
        b = _base_usage()
        b["cpu"]["usage"] = a["cpu"]["usage"] + 0.4  # 同档
        assert runtime._usage_fingerprint(a, total) == runtime._usage_fingerprint(b, total)

    def test_large_delta_changes_fingerprint(self):
        from src.apps.node_manager.node_client import runtime

        total = 8 * 1024**3
        a = _base_usage()
        b = _base_usage()
        b["cpu"]["usage"] = a["cpu"]["usage"] + 5.0
        b["memory"]["used"] = a["memory"]["used"] + 8 * 1024**3 // 4
        assert runtime._usage_fingerprint(a, total) != runtime._usage_fingerprint(b, total)


class TestUsageThrottle:
    def test_first_publish_with_subscriber(self):
        from src.apps.node_manager.node_client import runtime

        key = "node_usage_event:node-evt"
        cache.delete(key)
        received: list[dict] = []
        EventBus().subscribe("node.usage_updated", "t", lambda e: received.append(dict(e.data)))
        runtime._maybe_publish_usage_event(_FakeConsumer(), _base_usage())
        assert len(received) == 1
        assert received[0]["node_uuid"] == "node-evt"
        assert received[0]["cpu_usage"] == 52.0

    def test_same_fingerprint_within_interval_is_suppressed(self):
        from src.apps.node_manager.node_client import runtime

        key = "node_usage_event:node-evt"
        cache.delete(key)
        received: list[dict] = []
        EventBus().subscribe("node.usage_updated", "t", lambda e: received.append(dict(e.data)))
        runtime._maybe_publish_usage_event(_FakeConsumer(), _base_usage())
        assert len(received) == 1
        # 相同指纹 + 短间隔内再次调用：必须抑制
        runtime._maybe_publish_usage_event(_FakeConsumer(), _base_usage())
        assert len(received) == 1

    def test_cooldown_window_suppresses_even_changed_value(self):
        from src.apps.node_manager.node_client import runtime
        from src.util.cache_keys import CACHE_PREFIX_NODE_USAGE_EVENT

        node_uuid = "node-evt"
        key = CACHE_PREFIX_NODE_USAGE_EVENT + node_uuid
        # 模拟 1 秒前刚广播过（短于最小间隔 5s）
        cache.set(key, (time.time() - 1.0, [0] * 8), timeout=30)
        received: list[dict] = []
        EventBus().subscribe("node.usage_updated", "t", lambda e: received.append(dict(e.data)))
        changed = _base_usage()
        changed["cpu"]["usage"] = 99.0
        runtime._maybe_publish_usage_event(_FakeConsumer(), changed)
        assert received == [], "冷却窗内即使数值变化也不应广播"

    def test_invalid_payload_publishes_nothing(self):
        from src.apps.node_manager.node_client import runtime

        cache.delete("node_usage_event:node-evt")
        received: list[dict] = []
        EventBus().subscribe("node.usage_updated", "t", lambda e: received.append(dict(e.data)))
        runtime._maybe_publish_usage_event(_FakeConsumer(), {"cpu": "corrupt"})
        assert received == []

    def test_publish_failure_never_raises(self):
        """总线异常不得反噬遥测热路径。"""
        from src.apps.node_manager.node_client import runtime

        cache.delete("node_usage_event:node-evt")
        EventBus().subscribe("node.usage_updated", "t", lambda e: (_ for _ in ()).throw(RuntimeError("x")))
        # 不应抛出（host_publish 已兜底，helper 自身另有嵌套 try）
        runtime._maybe_publish_usage_event(_FakeConsumer(), _base_usage())
        cache.delete("node_usage_event:node-evt")


def _capture_events(names: list[str]) -> dict[str, list[dict]]:
    captured: dict[str, list[dict]] = {name: [] for name in names}

    def make_handler(name: str):
        def handler(event: Event) -> None:
            captured[name].append(dict(event.data))
        return handler

    for name in names:
        EventBus().subscribe(name, "capture", make_handler(name))
    return captured


class TestHelperMaskAndDelivery:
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
        from src.apps.group.drift.services.drift_service import _publish_drift_event

        captured = _capture_events(["drift.finding", "drift.complete"])
        _publish_drift_event("drift.finding", {"run_uuid": "r1", "node_uuid": "n1", "probe_uuid": "p1", "severity": "High"})
        _publish_drift_event("drift.complete", {"run_uuid": "r1", "total_findings": 2, "drifted_nodes": 1, "total_nodes": 4})
        assert captured["drift.finding"][0]["severity"] == "High"
        assert captured["drift.complete"][0]["total_nodes"] == 4

    def test_file_dist_helper_and_dispatcher_helper(self):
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
