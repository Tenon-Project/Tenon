from unittest.mock import Mock

import pytest

from src.apps.core.business_logs.adapters.clickhouse import _event_to_rows, _reassemble_rows
from src.tests.business_logs.test_adapters_contract import _make_event
from src.apps.core.business_logs.stream_consumer import BusinessLogStreamConsumer


@pytest.mark.parametrize("body", [b"__b64__:YWJj", b"__b64__:not-base64", b"\xff\x00\xfe", b""])
def test_clickhouse_chunk_encoding_is_unambiguous(body):
    event = _make_event(body=body)
    assert _reassemble_rows(_event_to_rows(event))[0].body == body


def test_redis_pending_recovery_runs_when_database_backfill_fails(monkeypatch):
    consumer = BusinessLogStreamConsumer(service=Mock())
    redis = Mock()
    redis.xreadgroup.return_value = []
    redis.xautoclaim.return_value = ("0-0", [], [])
    monkeypatch.setattr("src.apps.core.business_logs.stream_consumer.get_redis_client", lambda: redis)

    def broken_backfill():
        consumer.stop()
        raise RuntimeError("database unavailable")

    monkeypatch.setattr("src.apps.core.business_logs.stream_consumer.run_backfill_once", broken_backfill)
    consumer.run()
    redis.xautoclaim.assert_called_once()


@pytest.mark.django_db(transaction=True)
def test_postgresql_late_ack_preserves_pending_data():
    from concurrent.futures import ThreadPoolExecutor
    from threading import Event
    from django.db import connection, connections, transaction
    from src.apps.core.business_logs.models import LogDelivery, LogRouting
    from src.apps.core.business_logs.recovery import acknowledge_backfill, claim_due_deliveries
    from src.apps.core.business_logs.routing import ensure_default_routing
    from src.apps.core.business_logs.staging import stage_events_atomic

    if connection.vendor != "postgresql":
        pytest.skip("requires independent PostgreSQL connections")
    epoch = ensure_default_routing().epoch
    stage_events_atomic([_make_event()], target_epoch=epoch, reason="backend_down", last_error_code="TEST")
    lease, rows = claim_due_deliveries(current_epoch=epoch)
    row = rows[0][0]
    started = Event()

    def late_ack():
        try:
            started.set()
            return acknowledge_backfill(row.pk, lease_id=lease, claimed_epoch=epoch)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(1) as pool:
        with transaction.atomic():
            route = LogRouting.objects.select_for_update().get(pk=1)
            future = pool.submit(late_ack)
            assert started.wait(5)
            route.epoch += 1
            route.save(update_fields=["epoch"])
        assert future.result(timeout=5) is False
    assert LogDelivery.objects.filter(pk=row.pk, lease_id=lease).exists()


def test_migration_reads_committed_receipt_only_after_verifying_binding():
    from datetime import datetime, timezone
    from hashlib import sha256
    from types import SimpleNamespace
    from uuid import uuid4
    from src.apps.core.business_logs.legacy_execution import _frame_receipt
    proj, job = uuid4(), uuid4()
    body = "历史日志".encode()
    digest = sha256(body).hexdigest()
    key = f"guarded/jobs/{job}/executions/exec1/reliable-logs/stdout/{digest}/{0:020}.bin"
    row = SimpleNamespace(job_id=job, project_id=proj, stream="stdout", object_key=key,
                          byte_size=len(body), content_text=body.decode(), stream_offset=0,
                          sequence=0, redacted_digest=digest, created_at=datetime.now(timezone.utc))
    cursor = SimpleNamespace(job_id=job, project_id=proj, next_sequence=1, exec_handle_id="exec1")
    event = _frame_receipt(row, cursor, {job: proj})
    assert event.body == body
    assert event.event_id == _frame_receipt(row, cursor, {job: proj}).event_id
    cursor.exec_handle_id = "archived-other"
    with pytest.raises(ValueError, match="identity mismatch"):
        _frame_receipt(row, cursor, {job: proj})


@pytest.mark.django_db
def test_last_match_after_first_thousand_is_found_and_exported():
    from src.apps.core.business_logs.adapters.django_db import DjangoDBLogAdapter
    from src.apps.core.business_logs.contracts import LogQueryFilter, LogScope
    from src.apps.core.business_logs.routing import ensure_default_routing
    from src.apps.core.business_logs.service import BusinessLogService

    ensure_default_routing()
    rows = [_make_event(seq=i, source_offset=4*i, stored_offset=4*i,
                        body=b"row\n" if i < 1000 else b"last-needle\n") for i in range(1001)]
    adapter = DjangoDBLogAdapter()
    for start in range(0, len(rows), 100):
        assert adapter.write_batch(rows[start:start+100], epoch=1).all_durable_or_staged
    svc = BusinessLogService()
    scope = LogScope("training", "proj-1")
    result = svc.search_execution(scope, execution_id="exec-1", stream="stderr", keyword="last-needle")
    assert result.coverage == "complete"
    assert len(result.hits) == 1 and result.hits[0].seq_end == "1000"
    assert [ev.seq for page in svc._pages(scope, LogQueryFilter(execution_id="exec-1", direction="newer"))
            for ev in page.items] == list(range(1001))


@pytest.mark.parametrize("body,keyword,visible,start,end,display", [
    (b"A\x1b[31mB\x1b[0m", "AB", "AB", 0, 7, (0,2)),
    ("甲😀\x1b[31m乙".encode(), "乙", "甲😀乙", 12, 15, (3,4)),
    (b"abcd\b\bX", "Xd", "abXd", 3, 7, (2,4)),
    ("a👩‍💻Z\b\b中".encode(), "中Z", "a中Z", 12, 18, (1,3)),
])
def test_offsets_refer_to_original_bytes_and_utf16_display(body, keyword, visible, start, end, display):
    from src.apps.core.business_logs.text_search import search_events_literal
    hits, _, partial = search_events_literal([_make_event(body=body, stored_offset=100)], keyword)
    assert not partial
    hit, = hits
    assert (hit.text, hit.match_start, hit.match_end, hit.display_ranges) == (visible,str(100+start),str(100+end),(display,))


def test_search_long_line_tail_is_reachable_and_bounded():
    from src.apps.core.business_logs.text_search import search_events_literal
    start = 300000
    hits, _, partial = search_events_literal([_make_event(body=b"x"*start+b"TARGET\n")], "TARGET")
    hit, = hits
    assert not partial and hit.line_start == "0" and hit.match_start == str(start)
    assert hit.continued and len(hit.text) < 1024 and hit.segment_start == str(start-256)



@pytest.mark.django_db
def test_deep_context_seeks_inside_durable_backend_without_retained_receipts():
    from src.apps.core.business_logs.adapters.django_db import DjangoDBLogAdapter
    from src.apps.core.business_logs.contracts import LogQueryFilter, LogScope
    from src.apps.core.business_logs.routing import ensure_default_routing
    from src.apps.core.business_logs.service import BusinessLogService
    from src.apps.core.business_logs.execution_view import _context
    ensure_default_routing()
    payload = b"x"*65535+b"\n"
    count = 140
    rows = [_make_event(seq=i, source_offset=i*len(payload), stored_offset=i*len(payload), body=payload)
            for i in range(count)]
    assert DjangoDBLogAdapter().write_batch(rows,epoch=1).all_durable_or_staged
    class CountingService(BusinessLogService):
        loaded = 0
        def query(self,scope,qf,**kwargs):
            page=super().query(scope,qf,**kwargs)
            if qf.include_body:
                self.loaded+=sum(item.byte_len for item in page.items)
            return page
    service = CountingService()
    scope = LogScope("training","proj-1",allowed_resource_ids=(rows[0].resource_id,),allowed_execution_ids=("exec-1",))
    qf = LogQueryFilter(resource_id=rows[0].resource_id,execution_id="exec-1",stream="stderr",direction="newer")
    data = _context(service,scope,qf,"exec-1","stderr",135*len(payload)+55000,1,1)
    assert data["coverage"]=="complete" and [x["seq_start"] for x in data["items"]]==["134","135","136"]
    assert int(data["items"][1]["segment_start"])>135*len(payload) and data["items"][1]["continued"]
    assert service.loaded < 6*1024*1024

def test_clickhouse_terminal_gap_is_not_first_committed_frame():
    from dataclasses import replace
    from src.apps.core.business_logs.adapters.clickhouse import ClickHouseLogAdapter, _UNSEQUENCED_CAPTURE
    from src.apps.core.business_logs.contracts import LogScope, LogQueryFilter
    ordinary = _make_event(seq=0, source_offset=0, stored_offset=0, body=b"")
    terminal = replace(ordinary, stream=None, record_type="gap", seq=None, stored_offset=None, source_offset=None)
    legacy_row = _event_to_rows(terminal)
    assert legacy_row[0]["seq"] == 0
    restored, = _reassemble_rows(legacy_row)
    assert restored.seq is None and restored.source_offset is None and restored.stored_offset is None
    typed = replace(ordinary, record_type="gap",attrs={"gap_size":4})
    restored, = _reassemble_rows(_event_to_rows(typed))
    assert restored.seq == 0 and restored.source_offset == 0 and restored.stored_offset == 0
    adapter = object.__new__(ClickHouseLogAdapter)
    where, _ = adapter._build_where(LogScope("training","project"),LogQueryFilter(execution_id="exec",seq_from=0,seq_to=1))
    assert "NOT "+_UNSEQUENCED_CAPTURE in where
