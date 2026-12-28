"""仪表盘 SSE 事件流定时器测试：负载合并推送与线程连接清理。"""
from __future__ import annotations

import threading
import time

import pytest

from src.apps.dashboard import event_stream


@pytest.mark.dashboard_real_timer
def test_real_dashboard_timer_coalesces_and_closes_thread_connection(monkeypatch):
    """验证定时器合并推送最新负载并关闭线程数据库连接。

    Args:
        monkeypatch: pytest monkeypatch 夹具。
    """
    with event_stream._pending_lock:
        existing = tuple(event_stream._pending_timers.values())
    for timer in existing:
        timer.join(timeout=3)
        assert not timer.is_alive()
    monkeypatch.setattr(event_stream, "_COALESCE_SECONDS", 0.2)
    monkeypatch.setattr(event_stream, "_pending_timers", {})
    event = event_stream.EVENT_NODE_COUNT_CHANGE
    monkeypatch.setattr(event_stream, "_last_emit_at", {event: time.monotonic()})
    emitted, lifecycle = [], []
    main_thread = threading.get_ident()
    payload = {"total": 1}

    def publish(channel, event_type, value, **_kwargs):
        """记录推送的 SSE 事件以供断言检查。

        Args:
            channel: 目标 SSE 频道名称。
            event_type: 事件类型标识。
            value: 推送的负载字典。
            **_kwargs: 未使用的发布器关键字参数。
        """
        emitted.append((channel, event_type, value.copy()))

    monkeypatch.setattr(event_stream, "publish_compatible_sse_event", publish)
    monkeypatch.setattr(event_stream, "close_old_connections",
                        lambda: lifecycle.append(("start", threading.get_ident())))
    monkeypatch.setattr(event_stream.connections, "close_all",
                        lambda: lifecycle.append(("close", threading.get_ident())))
    # Hold the actual timer callback (not a fake timer) until both changes are
    # submitted. A slow CI scheduler can otherwise run it before this test reads
    # _pending_timers, even though the implementation is correct.
    release = threading.Event()
    original_callback = event_stream._emit_on_timer_thread

    def gated_callback(*args):
        """等待放行信号后再执行原始回调，保证时序可控。"""
        assert release.wait(timeout=5)
        original_callback(*args)

    monkeypatch.setattr(event_stream, "_emit_on_timer_thread", gated_callback)
    timer = None
    try:
        event_stream._emit(event_stream.DASHBOARD_STREAM_CHANNEL, event, lambda: payload)
        with event_stream._pending_lock:
            timer = event_stream._pending_timers[event]
        assert isinstance(timer, threading.Timer)
        payload["total"] = 2
        event_stream._emit(event_stream.DASHBOARD_STREAM_CHANNEL, event, lambda: payload)
        with event_stream._pending_lock:
            assert event_stream._pending_timers[event] is timer
    finally:
        release.set()
        if timer is not None:
            timer.join(timeout=5)
    assert not timer.is_alive()
    assert emitted == [(event_stream.DASHBOARD_STREAM_CHANNEL, event, {"total": 2})]
    assert len(lifecycle) == 2 and lifecycle[0][0] == "start" and lifecycle[1][0] == "close"
    assert lifecycle[0][1] == lifecycle[1][1] != main_thread
    assert event not in event_stream._pending_timers


@pytest.mark.django_db
def test_count_payload_reads_exact_consistent_snapshot():
    """验证节点计数负载返回精确一致的总数、在线数与离线数。"""
    from uuid import uuid4
    from src.apps.node_manager.models import Node, Node_BaseInfo
    before = event_stream._node_count_payload()
    for online in (True, False):
        value = uuid4().hex
        node = Node.objects.create(uuid=value, name=value[:10],
                                   token_hash=value, token_salt=value[:16])
        Node_BaseInfo.objects.create(node=node, online=online)
    assert event_stream._node_count_payload() == {
        "total": before["total"] + 2, "online": before["online"] + 1,
        "offline": before["offline"] + 1,
    }


@pytest.mark.postgresql
@pytest.mark.django_db(transaction=True)
@pytest.mark.dashboard_real_timer
def test_real_postgres_commit_emits_exact_final_counter(monkeypatch):
    """验证 PostgreSQL 事务提交后推送精确的最终节点计数。

    Args:
        monkeypatch: pytest monkeypatch 夹具。
    """
    from uuid import uuid4
    from django.db import connection, transaction
    from src.apps.node_manager.models import Node, Node_BaseInfo
    assert connection.vendor == "postgresql"

    # 事务测试可能紧接在其他生产者之后运行；先等待现有定时器线程结束，避免前序测试状态泄漏影响断言。
    with event_stream._pending_lock:
        existing = tuple(event_stream._pending_timers.values())
    for timer in existing:
        timer.join(timeout=3)
        assert not timer.is_alive()
    monkeypatch.setattr(event_stream, "_pending_timers", {})
    monkeypatch.setattr(event_stream, "_last_emit_at", {
        event_stream.EVENT_NODE_COUNT_CHANGE: time.monotonic()})
    monkeypatch.setattr(event_stream, "_COALESCE_SECONDS", 0.2)
    emitted = []
    ready = threading.Event()

    def publish(channel, event_type, value, **_kwargs):
        """捕获节点计数变更事件并置位完成信号。

        Args:
            channel: 目标 SSE 频道名称。
            event_type: 事件类型标识。
            value: 推送的负载字典。
            **_kwargs: 未使用的发布器关键字参数。
        """
        if channel == event_stream.DASHBOARD_STREAM_CHANNEL and event_type == event_stream.EVENT_NODE_COUNT_CHANGE:
            emitted.append(value)
            ready.set()

    monkeypatch.setattr(event_stream, "publish_compatible_sse_event", publish)
    baseline = event_stream._node_count_payload()
    with transaction.atomic():
        key = uuid4().hex
        node = Node.objects.create(uuid=key, name=key[:12], token_hash=key, token_salt=key[:16])
        Node_BaseInfo.objects.create(node=node, online=True)
        assert not emitted
    with event_stream._pending_lock:
        timers = tuple(event_stream._pending_timers.values())
    assert ready.wait(timeout=3)
    for timer in timers:
        timer.join(timeout=3)
        assert not timer.is_alive()
    assert emitted[-1] == {"total": baseline["total"] + 1, "online": baseline["online"] + 1,
                           "offline": baseline["offline"]}
