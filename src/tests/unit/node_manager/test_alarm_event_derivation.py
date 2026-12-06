"""node.alarm / node.alarm_resolved 事件派生单测（DB-free）。

审查回归（批次 4 P1-3/P1-5）：persist_alarm_status_changes 的插件事件派生
必须**只在状态迁移（触发↔解除）时广播**——活动期内同事件持续告警时
last_phase_value 抖动不得逐轮重复发 node.alarm（阈值附近 CPU 97↔98↔97）。
upsert 失败也不得阻断派生。
"""
from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest

from src.apps.node_manager.node_client import telemetry
from src.apps.node_manager.services import alarm_state
from src.apps.plugin.core.event_bus import Event, EventBus


class _FakeNode:
    pk = 1


class _FakeConsumer:
    """遥测告警链路的 consumer 替身：只挂 persist_alarm_status_changes 读取的键。"""

    def __init__(self, status: dict, synced: dict) -> None:
        self._node_client__alarm = True
        self._node_client__node = _FakeNode()
        self._node_client__node_uuid = "e35f9a1b2c4d5e6f7a8b9c0d1e2f3a4b"
        self._node_client__alarm_status = status
        self._node_client__alarm_synced = synced


@pytest.fixture(autouse=True)
def _reset_bus():
    bus = EventBus()
    yield
    bus._subscribers.clear()


@pytest.fixture
def _patch_upsert(monkeypatch: pytest.MonkeyPatch):
    """落库 mirror 打桩成无操作（单测不打真实数据库），返回捕获表。"""
    calls: list[tuple] = []

    def fake_upsert(node, entries: dict) -> None:
        calls.append((node, entries))

    monkeypatch.setattr(alarm_state, "upsert_alarm_states", fake_upsert)
    return calls


def _fake_event(event_id: int):
    """Node_Event 替身：status_snapshot 读 event.pk，事件载荷读 event.id。"""
    return SimpleNamespace(pk=event_id, id=event_id)


def _entry(alerted: bool, event, start, end, last) -> dict:
    return {
        "alerted": alerted,
        "event": event,
        "event_start_time": start,
        "event_end_time": end,
        "last_phase_value": last,
    }


def _snapshot(alerted: bool, pk, start, end, last) -> tuple:
    return (bool(alerted), pk, start, end, str(last or ""))


def _capture(names: list[str]) -> dict[str, list[dict]]:
    captured: dict[str, list[dict]] = {name: [] for name in names}

    def make_handler(name: str):
        def handler(event: Event) -> None:
            captured[name].append(dict(event.data))
        return handler

    for name in names:
        EventBus().subscribe(name, "cap", make_handler(name))
    return captured


class TestAlarmEventDerivation:
    def test_trigger_transition_publishes_node_alarm(self, _patch_upsert):
        """从无基线进入活动告警：null→有值迁移必须发 node.alarm 且载荷完整。"""
        entry = _entry(False, _fake_event(7), 1000.0, None, "95")
        consumer = _FakeConsumer(
            {"cpu": entry},
            {"cpu": _snapshot(False, None, None, None, "")},
        )
        captured = _capture(["node.alarm", "node.alarm_resolved"])
        asyncio.run(telemetry.persist_alarm_status_changes(consumer))
        assert len(captured["node.alarm"]) == 1
        assert captured["node.alarm"][0] == {
            "node_uuid": consumer._node_client__node_uuid,
            "channel": "cpu",
            "value": "95",
            "event_id": 7,
        }
        assert captured["node.alarm_resolved"] == []

    def test_ongoing_value_change_during_active_window_does_not_broadcast(
        self, _patch_upsert
    ):
        """活动期内阶段值变化（same event 持续告警）不得重复发 node.alarm。"""
        entry = _entry(True, _fake_event(7), 1000.0, None, "97")
        consumer = _FakeConsumer(
            {"cpu": entry},
            {"cpu": _snapshot(True, 7, 1000.0, None, "95")},
        )
        captured = _capture(["node.alarm", "node.alarm_resolved"])
        asyncio.run(telemetry.persist_alarm_status_changes(consumer))
        assert captured["node.alarm"] == []
        assert captured["node.alarm_resolved"] == []

    def test_alerted_flag_change_alone_does_not_broadcast(self, _patch_upsert):
        """仅通知标记（alerted）变化、事件仍在活动时不发事件。"""
        entry = _entry(True, _fake_event(7), 1000.0, None, "95")
        consumer = _FakeConsumer(
            {"cpu": entry},
            {"cpu": _snapshot(False, 7, 1000.0, None, "95")},
        )
        captured = _capture(["node.alarm", "node.alarm_resolved"])
        asyncio.run(telemetry.persist_alarm_status_changes(consumer))
        assert captured["node.alarm"] == []
        assert captured["node.alarm_resolved"] == []

    def test_resolve_transition_publishes_node_alarm_resolved(self, _patch_upsert):
        """活动告警解除（有值→None）必须发 node.alarm_resolved。"""
        entry = _entry(False, None, None, 2000.0, None)
        consumer = _FakeConsumer(
            {"cpu": entry},
            {"cpu": _snapshot(True, 7, 1000.0, 2000.0, "50")},
        )
        captured = _capture(["node.alarm", "node.alarm_resolved"])
        asyncio.run(telemetry.persist_alarm_status_changes(consumer))
        assert captured["node.alarm"] == []
        assert len(captured["node.alarm_resolved"]) == 1
        assert captured["node.alarm_resolved"][0]["channel"] == "cpu"
        assert captured["node.alarm_resolved"][0]["event_id"] is None

    def test_disk_channel_prefix_is_stripped_in_payload(self, _patch_upsert):
        """磁盘通道 payload channel 取设备名（前缀 disk: 剥离），当前行为锁定。"""
        entry = _entry(False, _fake_event(3), 1000.0, None, "82")
        consumer = _FakeConsumer(
            {"disk": {"sda1": entry}},
            {"disk:sda1": _snapshot(False, None, None, None, "")},
        )
        captured = _capture(["node.alarm", "node.alarm_resolved"])
        asyncio.run(telemetry.persist_alarm_status_changes(consumer))
        assert len(captured["node.alarm"]) == 1
        assert captured["node.alarm"][0]["channel"] == "sda1"

    def test_upsert_failure_does_not_block_event_derivation(
        self, _patch_upsert, monkeypatch: pytest.MonkeyPatch
    ):
        """镜像落库失败只告警，事件派生照常执行（非阻断要求）。"""
        def boom(node, entries: dict) -> None:
            raise RuntimeError("upsert exploded")

        monkeypatch.setattr(alarm_state, "upsert_alarm_states", boom)
        entry = _entry(False, None, time.time(), None, "77")
        consumer = _FakeConsumer(
            {"cpu": entry},
            {"cpu": _snapshot(False, None, None, None, "")},
        )
        captured = _capture(["node.alarm", "node.alarm_resolved"])
        asyncio.run(telemetry.persist_alarm_status_changes(consumer))
        assert len(captured["node.alarm"]) == 1

    def test_no_change_means_no_publish_and_no_upsert(self, _patch_upsert):
        """状态与基线一致时不落库、不发事件（遥测静默）。"""
        entry = _entry(True, _fake_event(7), 1000.0, None, "95")
        consumer = _FakeConsumer(
            {"cpu": entry},
            {"cpu": _snapshot(True, 7, 1000.0, None, "95")},
        )
        captured = _capture(["node.alarm", "node.alarm_resolved"])
        asyncio.run(telemetry.persist_alarm_status_changes(consumer))
        assert captured["node.alarm"] == []
        assert captured["node.alarm_resolved"] == []
        assert _patch_upsert == []
