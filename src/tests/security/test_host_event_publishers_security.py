"""宿主 → 插件 EventBus 发布边界安全回归（安全矩阵
plugin_contracts.host_event_bus_publishers）。

覆盖：
1. 敏感字段（token/password 等）经发布链路脱敏后到达订阅者（不得裸传）；
2. 非契约事件名被拒绝且不上总线（打错名不变成新的广播面）；
3. 发布异常不阻断宿主主流程（登录/遥测侧调用点不得被事件机制拖垮）；
4. 脱敏是值级屏蔽而非键级剥离（字段仍存在但值已掩，保持载荷 schema 稳定）。
"""
from __future__ import annotations

import pytest

from src.apps.core.events.host_publish import host_publish_plugin_event
from src.apps.plugin.core.event_bus import Event, EventBus

_SUBSCRIBER_ID = "sec-host-event-sub"
_SUBSCRIBER_ID_FAIL = "sec-host-event-sub-fail"


class _RecordingPlugin:
    """记录收到事件载荷的插件订阅者替身。"""

    def __init__(self) -> None:
        """初始化载荷记录列表。"""
        self.received: list[dict] = []

    def handle(self, event: Event) -> None:
        """记录事件数据副本。"""
        self.received.append(dict(event.data))


@pytest.fixture
def subscriber():
    """订阅目标事件并记录载荷；teardown 清场避免跨用例污染。"""
    yield _RecordingPlugin()
    for name in list(EventBus()._subscribers):
        subs = EventBus()._subscribers[name]
        subs[:] = [s for s in subs if s["plugin_id"] not in (_SUBSCRIBER_ID, _SUBSCRIBER_ID_FAIL)]
        if not subs:
            del EventBus()._subscribers[name]


def test_sensitive_fields_are_masked_for_subscribers(subscriber):
    """订阅者收到的载荷中 token/password 已是掩码值。"""
    EventBus().subscribe("user.login", _SUBSCRIBER_ID, subscriber.handle)
    host_publish_plugin_event("user.login", {
        "user_id": 42,
        "userName": "alice",
        "ip": "10.0.0.7",
        "access_token": "eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "password": "SuperSecret123",
    })
    assert len(subscriber.received) == 1
    payload = subscriber.received[0]
    assert "eyJhbGciOiJIUzI1NiJ9.payload.sig" not in repr(payload)
    assert "SuperSecret123" not in repr(payload)
    assert payload["ip"] == "10.0.0.7"
    assert payload["user_id"] == 42


def test_masking_preserves_keys_not_only_values(subscriber):
    """脱敏保留字段键（schema 稳定），仅把值替换为掩码。"""
    EventBus().subscribe("user.login", _SUBSCRIBER_ID, subscriber.handle)
    host_publish_plugin_event("user.login", {"userName": "bob", "password": "abc"})
    payload = subscriber.received[0]
    assert "password" in payload
    assert payload["password"] == "***"  # len<=4 一律 ***


def test_off_contract_event_name_is_rejected_and_not_published():
    """非契约/历史别名事件名被 host_publish 入口拒绝，不会成为新广播面。

    ``command.start`` 是已废弃的历史别名（见 B-8）：冻结契约
    ``BUILTIN_PLUGIN_EVENTS`` 内不含它，``host_publish`` 必须直接拒绝，
    防止发布方打错名后事件悄无痕迹地消失。
    """
    with pytest.raises(ValueError, match="不在宿主内置事件契约内"):
        host_publish_plugin_event("command.start", {"task_uuid": "x"})


def test_publish_failure_never_breaks_caller():
    """订阅者抛错不得向宿主主流程冒泡（登录/遥测链路不被事件拖垮）。"""
    def boom(event: Event) -> None:
        """模拟订阅者异常。"""
        raise RuntimeError("subscriber exploded")

    EventBus().subscribe("node.alarm", _SUBSCRIBER_ID_FAIL, boom)
    try:
        host_publish_plugin_event("node.alarm", {"node_uuid": "n1", "channel": "cpu"})
    finally:
        EventBus().unsubscribe("node.alarm", _SUBSCRIBER_ID_FAIL)


def test_terminal_session_payload_carries_no_credentials(subscriber):
    """终端会话事件载荷仅含节点/会话/发送方标识（发布点契约）。"""
    EventBus().subscribe("terminal.session_created", _SUBSCRIBER_ID, subscriber.handle)
    host_publish_plugin_event("terminal.session_created", {
        "node_uuid": "n" * 32,
        "session_id": "s" * 32,
        "sender": "ws-channel-1",
    })
    assert set(subscriber.received[0]) == {"node_uuid", "session_id", "sender"}


def test_high_freq_events_are_bounded_by_host_publish_contract(subscriber):
    """高频遥测事件名隶属契约；发布本身幂等无副作用（节流在遥测侧）。"""
    EventBus().subscribe("node.usage_updated", _SUBSCRIBER_ID, subscriber.handle)
    for _ in range(3):
        host_publish_plugin_event("node.usage_updated", {"node_uuid": "n1"})
    assert len(subscriber.received) == 3
