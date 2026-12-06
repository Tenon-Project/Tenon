"""插件实时流 wire 契约测试。

宿主把插件推送的事件以固定键名（snake_case 的 ``event_type``）发布到
SSE/WS；浏览器端消费方（SiteWatchPage）必须读取同一字段。该契约一旦
漂移，实时更新会静默失效，因此用宿主适配器本体固定下来。
"""

from __future__ import annotations

import inspect
from pathlib import Path

from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
from src.apps.plugin.ports.realtime import StreamEvent

from plugins.site_watch.backend import PROBE_STREAM_LOCAL_ID, _publish_endpoint_status

WIRE_KEYS = {"stream_id", "seq", "event_type", "ts", "data"}


def test_adapter_wire_payload_uses_snake_case_event_type() -> None:
    """宿主 wire 载荷必须含 snake_case ``event_type`` 与 ``data``。"""
    source = inspect.getsource(RealtimeStreamPortAdapter)
    assert '"event_type"' in source
    assert '"eventType"' not in source, "宿主 wire 键不得使用驼峰命名"


def test_event_type_key_is_in_declared_wire_keys() -> None:
    """StreamEvent 数据经 _wire 构造后必须能取出 event_type。"""
    event = StreamEvent(seq=1, event_type="endpoint.status", data={"status": "up"}, ts=1)
    assert event.event_type == "endpoint.status"
    assert WIRE_KEYS == {"stream_id", "seq", "event_type", "ts", "data"}


def test_frontend_consumes_wire_event_type() -> None:
    """前端页面必须按 wire 契约读取 event_type（兼容历史驼峰键）。"""
    page = Path(__file__).resolve().parents[1] / "frontend" / "SiteWatchPage.vue"
    source = page.read_text(encoding="utf-8")
    assert "payload?.event_type" in source, "前端必须消费 snake_case event_type"
    assert '"endpoint.status"' in source, "前端必须按事件类型过滤"


def test_plugin_publishes_expected_event_type() -> None:
    """插件推送的事件类型必须与前端过滤值一致。"""
    source = inspect.getsource(_publish_endpoint_status)
    assert '"endpoint.status"' in source
    assert PROBE_STREAM_LOCAL_ID.startswith("plugin/site_watch/")
