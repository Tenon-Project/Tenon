"""Milestone 2 测试：Redis 不可用降级暂存、恢复补写、切换代次防误删与双源合并查询。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import uuid

import pytest

from src.apps.core.business_logs.adapters.base import AdapterUnavailableError
from src.apps.core.business_logs.contracts import (
    BatchItemResult,
    BatchResult,
    LogDeletionSelector,
    LogEventV1,
    LogQueryFilter,
    LogScope,
)
from src.apps.core.business_logs.deletion import create_deletion_rule
from src.apps.core.business_logs.models import (
    DjangoLogRecord,
    LogBackendProfile,
    LogDelivery,
    LogRouting,
)
from src.apps.core.business_logs.recovery import acknowledge_backfill, claim_due_deliveries, run_backfill_once
from src.apps.core.business_logs.routing import ensure_default_routing, invalidate_routing_cache
from src.apps.core.business_logs.service import BusinessLogService
from src.apps.core.business_logs.staging import stage_events_atomic
from src.apps.core.business_logs.stream_consumer import BusinessLogStreamConsumer

pytestmark = pytest.mark.django_db


def _ev(event_id: str | None = None, body: bytes = b"payload", ts: datetime | None = None, kind: str = "operation") -> LogEventV1:
    t = ts or datetime(2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc)
    return LogEventV1(
        event_id=event_id or str(uuid.uuid4()),
        owner="audit",
        scope_id="global",
        kind=kind,
        occurred_at=t,
        accepted_at=t,
        resource_type="user",
        resource_id="u1",
        body=body,
    )


class _UnavailableAdapter:
    driver = "clickhouse"

    def write_batch(self, events, *, epoch):
        raise AdapterUnavailableError("WRITE_TIMEOUT", "down")

    def query(self, scope, qf, *, rules, limit, after_key=None, as_of=None):
        raise AdapterUnavailableError("BACKEND_UNAVAILABLE", "down")


class _StubExternalAdapter:
    driver = "clickhouse"

    def __init__(self, events=None):
        self.stored = list(events or [])

    def write_batch(self, events, *, epoch):
        self.stored.extend(events)
        return BatchResult(
            items=tuple(BatchItemResult(e.event_id, "accepted") for e in events),
            backend_epoch=epoch,
            driver=self.driver,
        )

    def query(self, scope, qf, *, rules, limit, after_key=None, as_of=None):
        from src.apps.core.business_logs.adapters.base import AdapterQueryResult

        return AdapterQueryResult(events=tuple(self.stored[:limit]), has_more=False)


def test_redis_unavailable_falls_back_to_staging_and_promotes_to_django():
    ensure_default_routing()
    scope = LogScope("audit", "global", actor_ref="admin")
    ev = _ev(body=b"audit-fallback")

    svc = BusinessLogService(redis_client_getter=lambda: None)
    res = svc.append_batch(scope, [ev], prefer_queue=True, fallback_to_staging=True)
    assert res.items[0].status == "staged"
    assert LogDelivery.objects.count() == 1

    # 降级状态下查询依然可见（去重）
    page = svc.query(scope, LogQueryFilter(kinds=("operation",)), limit=10)
    assert [i.event_id for i in page.items] == [ev.event_id]

    # 补写转正到 django 主库并清理暂存
    stats = run_backfill_once()
    assert stats.promoted == 1
    assert LogDelivery.objects.count() == 0
    assert DjangoLogRecord.objects.filter(event_id=ev.event_id).exists()


def test_dual_source_query_dedup_and_pending_only_coverage():
    ensure_default_routing()
    scope = LogScope("audit", "global", actor_ref="admin")
    t1 = datetime(2026, 12, 30, 9, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(seconds=5)
    ev1 = _ev(body=b"both", ts=t1)
    ev2 = _ev(body=b"staged-only", ts=t2)
    stage_events_atomic([ev1, ev2], target_epoch=1, reason="backend_unavailable")

    # 外部可用且包含 ev1 时：合并结果必须去重且覆盖为 complete
    ext = _StubExternalAdapter([ev1])
    svc_ok = BusinessLogService(adapter_factory=lambda _r: ext)
    page_ok = svc_ok.query(scope, LogQueryFilter(kinds=("operation",)), limit=10)
    assert page_ok.coverage == "complete"
    assert [e.event_id for e in page_ok.items] == [ev2.event_id, ev1.event_id]

    # 外部不可用时：仅返回暂存且 coverage 为 pending_only
    svc_down = BusinessLogService(adapter_factory=lambda _r: _UnavailableAdapter())
    page_down = svc_down.query(scope, LogQueryFilter(kinds=("operation",)), limit=10)
    assert page_down.coverage == "pending_only"
    assert {e.event_id for e in page_down.items} == {ev1.event_id, ev2.event_id}


def test_epoch_switch_blocks_stale_backfill_ack():
    routing = ensure_default_routing()
    ev = _ev(body=b"must-survive-switch")
    stage_events_atomic([ev], target_epoch=routing.epoch, reason="write_timeout")

    lease_id, pairs = claim_due_deliveries(batch_size=10, current_epoch=routing.epoch)
    assert len(pairs) == 1
    delivery_id = pairs[0][0].id

    # 模拟补写期间发生后端切换，epoch + 1
    new_profile = LogBackendProfile.objects.create(
        id=uuid.uuid4(),
        driver="clickhouse",
        endpoint="http://ch.local:8123",
        database_name="tenon",
        revision=1,
        enabled=1,
    )
    LogRouting.objects.filter(id=1).update(profile=new_profile, epoch=routing.epoch + 1)
    invalidate_routing_cache()

    # 旧 epoch 的迟到确认必须返回 False，且不得删除暂存记录
    assert acknowledge_backfill(delivery_id, lease_id=lease_id, claimed_epoch=routing.epoch) is False
    assert LogDelivery.objects.filter(id=delivery_id).exists()


def test_deletion_rule_blocks_backfill_resurrection():
    ensure_default_routing()
    scope = LogScope("audit", "global", actor_ref="admin")
    ev = _ev(body=b"deleted-before-backfill")
    stage_events_atomic([ev], target_epoch=1, reason="backend_unavailable")
    create_deletion_rule(
        scope,
        LogDeletionSelector(selector_type="event", kind="operation", event_id=ev.event_id),
        created_by="admin",
    )
    stats = run_backfill_once()
    assert stats.skipped_deleted == 1
    assert stats.promoted == 0
    assert not DjangoLogRecord.objects.filter(event_id=ev.event_id).exists()
    assert LogDelivery.objects.count() == 0


def test_stream_consumer_acks_valid_and_quarantines_invalid():
    ensure_default_routing()
    acked_ids: list[str] = []
    dlq_items: list[dict] = []

    class _FakeRedis:
        def pipeline(self, transaction):
            from contextlib import nullcontext
            return nullcontext(self)

        def xdel(self, stream, msg_id):
            assert msg_id in acked_ids

        def execute(self):
            return [1, 1]

        def xack(self, stream, group, msg_id):
            acked_ids.append(msg_id)

        def xadd(self, stream, fields, **kwargs):
            dlq_items.append(fields)

    ev = _ev(body=b"from-stream")
    consumer = BusinessLogStreamConsumer()
    fake = _FakeRedis()
    n = consumer.process_entries(
        fake,
        [
            ("1-0", {"payload": json.dumps(ev.to_envelope_dict())}),
            ("2-0", {"payload": "{not-json"}),
        ],
    )
    assert n == 1
    assert "1-0" in acked_ids
    assert "2-0" in acked_ids  # 坏消息已进死信后确认
    assert len(dlq_items) == 1
    assert DjangoLogRecord.objects.filter(event_id=ev.event_id).exists()

def test_health_distinguishes_retry_reason_quarantine_and_unproven_watermark():
    ensure_default_routing()
    bytes_large, bad_time = _ev(body=b"large"), _ev(body=b"old")
    class Failures:
        def write_batch(self, events, epoch):
            return BatchResult(items=tuple(BatchItemResult(ev.event_id,"failed",error_code=code,retryable=True)
                                           for ev,code in zip(events,("RECORD_TOO_LARGE","OUTSIDE_RETENTION"))))
    service = BusinessLogService(adapter_factory=lambda snapshot: Failures())
    scope = LogScope("audit","global",("operation",),is_system=True)
    assert service.append_batch(scope, [bytes_large,bad_time], prefer_queue=False).all_durable_or_staged
    assert dict(LogDelivery.objects.filter(event_id__in=[bytes_large.event_id,bad_time.event_id]).values_list("event_id","last_error_code")) == {
        uuid.UUID(bytes_large.event_id):"RECORD_TOO_LARGE", uuid.UUID(bad_time.event_id):"OUTSIDE_RETENTION"}
    LogDelivery.objects.filter(event_id=bytes_large.event_id).update(state="quarantined")
    health = service.health()
    assert health.pending_count==1 and health.quarantined_count==1 and health.write_state=="degraded"
    assert health.last_error_code in {"RECORD_TOO_LARGE","OUTSIDE_RETENTION"} and health.confirmed_through is None
