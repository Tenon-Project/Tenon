"""宿主插件事件发布包装（host_publish）单测。

覆盖批次 4「宿主事件发布方补齐」的统一入口契约：
- 事件名必须属于 BUILTIN_PLUGIN_EVENTS 冻结常量（编程错误必须抛 ValueError）；
- 载荷经 mask_sensitive_fields 脱敏后再广播（敏感字段不外泄）；
- 发布失败不抛异常给宿主主流程（登录/遥测/任务链路不得被事件拖垮）；
- 正常路径下订阅者真实收到事件（宿主发布 → 订阅者闭环的最小单元验证）。
"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from src.apps.core.events.host_publish import host_publish_plugin_event
from src.apps.plugin.core.event_bus import BUILTIN_PLUGIN_EVENTS, Event


@pytest.fixture
def clean_bus():
    """提供干净的事件总线，用例结束后清空订阅者。"""
    from src.apps.plugin.core.event_bus import EventBus

    bus = EventBus()
    yield bus
    bus._subscribers.clear()


def test_rejects_non_builtin_event_name(clean_bus):
    """非契约内事件名必须直接 ValueError（防止发布方打错名）。"""
    with pytest.raises(ValueError, match="不在宿主内置事件契约内"):
        host_publish_plugin_event("command.start", {"task_uuid": "t"})


def test_builtin_names_all_pass_contraction_check(clean_bus):
    """冻结常量内所有名称都允许发布（契约自洽）。"""
    for name in BUILTIN_PLUGIN_EVENTS:
        # 无订阅者时 publish 直接返回，不应抛错
        host_publish_plugin_event(name, {"probe": 1})


def test_payload_is_masked_before_broadcast(clean_bus):
    """敏感字段（token/password）必须脱敏后才到达订阅者。"""
    received: list[Event] = []
    receive = MagicMock(side_effect=lambda e: received.append(e))
    clean_bus.subscribe("user.login", "test-plugin", receive)
    host_publish_plugin_event("user.login", {
        "user_id": 7,
        "userName": "alice",
        "ip": "10.0.0.1",
        "password": "secret-password-123",
        "token": "abcdef123456",
    })
    receive.assert_called_once()
    payload = receive.call_args[0][0].data
    # mask_secret 规则：前 4 位保留，其余按原长全部替换为 *
    pwd = "secret-password-123"
    tok = "abcdef123456"
    assert payload["password"] == pwd[:4] + "*" * (len(pwd) - 4)
    assert payload["token"] == tok[:4] + "*" * (len(tok) - 4)
    assert payload["user_id"] == 7
    assert payload["userName"] == "alice"


def test_publish_failure_does_not_raise(clean_bus):
    """订阅者抛错只记告警，不向宿主主流程冒泡。"""
    clean_bus.subscribe("task.started", "bad-plugin", MagicMock(side_effect=RuntimeError("boom")))
    host_publish_plugin_event("task.started", {"task_uuid": "t-1"})


def test_subscriber_receives_published_event(clean_bus):
    """宿主发布 → 订阅者收到的闭环最小验证（非 Mock 总线，真实 EventBus）。"""
    captured: list[dict] = []

    def handler(event: Event) -> None:
        """记录收到的事件载荷供断言。"""
        captured.append(dict(event.data))

    clean_bus.subscribe("node.alarm", "test-subscriber", handler)
    host_publish_plugin_event("node.alarm", {
        "node_uuid": "node-1",
        "channel": "cpu",
        "value": 97,
    })
    assert captured == [{"node_uuid": "node-1", "channel": "cpu", "value": 97}]


def test_without_subscribers_publish_is_noop(clean_bus):
    """无订阅者的事件发布保持静默快速路径（不发通知、不抛错）。"""
    assert host_publish_plugin_event("terminal.session_created", {"session_id": "s1"}) is None
