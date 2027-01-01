"""Milestone 1 契约测试：LogEventV1、删除规则、游标、文本搜索与三套适配器。"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
import uuid

import httpx
import pytest

from src.apps.core.business_logs.adapters.base import AdapterError
from src.apps.core.business_logs.adapters.clickhouse import ClickHouseLogAdapter
from src.apps.core.business_logs.adapters.django_db import DjangoDBLogAdapter
from src.apps.core.business_logs.adapters.victorialogs import VictoriaLogsAdapter
from src.apps.core.business_logs.contracts import (
    LogDeletionSelector,
    LogEventV1,
    LogQueryFilter,
    LogScope,
    format_seq_key,
    format_seq_upper_bound,
)
from src.apps.core.business_logs.cursor import (
    CursorInvalidError,
    CursorPayload,
    decode_cursor,
    encode_cursor,
)
from src.apps.core.business_logs.deletion import (
    active_deletion_rules,
    create_deletion_rule,
    event_is_deleted,
)
from src.apps.core.business_logs.models import DjangoLogBlock, DjangoLogRecord
from src.apps.core.business_logs.routing import ProfileSnapshot
from src.apps.core.business_logs.text_search import search_events_literal

pytestmark = pytest.mark.django_db


def _make_event(
    *,
    event_id: str | None = None,
    owner: str = "training",
    scope_id: str = "proj-1",
    kind: str = "output",
    resource_type: str = "training_job",
    resource_id: str = "job-1",
    execution_id: str | None = "exec-1",
    stream: str | None = "stderr",
    seq: int | None = 0,
    source_offset: int | None = 0,
    stored_offset: int | None = 0,
    record_type: str = "fragment",
    body: bytes = b"hello",
    occurred_at: datetime | None = None,
    attrs: dict | None = None,
) -> LogEventV1:
    ts = occurred_at or datetime(2026, 12, 30, 8, 0, 0, tzinfo=timezone.utc)
    return LogEventV1(
        event_id=event_id or str(uuid.uuid4()),
        owner=owner,
        scope_id=scope_id,
        kind=kind,
        occurred_at=ts,
        accepted_at=ts,
        resource_type=resource_type,
        resource_id=resource_id,
        execution_id=execution_id,
        stream=stream,
        seq=seq,
        source_offset=source_offset,
        stored_offset=stored_offset,
        record_type=record_type,  # type: ignore[arg-type]
        body=body,
        attrs=attrs or {},
    )


def test_event_validation_and_seq_key_boundaries():
    with pytest.raises(ValueError, match="reserved identity field"):
        _make_event(attrs={"owner": "evil"})

    assert format_seq_key(None) is None
    assert format_seq_key(0) == "00000000000000000000"
    assert format_seq_key(41) == "00000000000000000041"
    assert format_seq_upper_bound((1 << 63)) == "09223372036854775808"

    # resource_time 选择器必须同时提供 resource_ref 与 cutoff_at
    ts = datetime(2026, 12, 30, 8, 0, 0, tzinfo=timezone.utc)
    sel = LogDeletionSelector(selector_type="resource_time", kind="output", resource_ref="job-1:exec-1", cutoff_at=ts)
    assert sel.resource_ref == "job-1:exec-1"
    with pytest.raises(ValueError):
        LogDeletionSelector(selector_type="resource_time", kind="output", resource_ref="job-1:exec-1")
    with pytest.raises(ValueError):
        LogDeletionSelector(selector_type="resource_time", kind="output", cutoff_at=ts)
    with pytest.raises(ValueError):
        LogDeletionSelector(selector_type="time", kind="output", resource_ref="job-1", cutoff_at=ts)


def test_cursor_binding_and_tamper_rejection():
    payload = CursorPayload(
        actor_ref="user:1",
        auth_version=3,
        query_hash="abc123",
        epoch=5,
        deletion_revision=2,
        direction="older",
        sort_key=("2026-12-30T08:00:00+00:00", str(uuid.uuid4())),
    )
    token = encode_cursor(payload)
    decoded = decode_cursor(
        token,
        expected_actor_ref="user:1",
        expected_auth_version=3,
        expected_query_hash="abc123",
        expected_epoch=5,
        expected_deletion_revision=2,
        expected_direction="older",
    )
    assert decoded == payload

    with pytest.raises(CursorInvalidError) as exc_info:
        decode_cursor(
            token,
            expected_actor_ref="user:2",
            expected_auth_version=3,
            expected_query_hash="abc123",
            expected_epoch=5,
            expected_deletion_revision=2,
            expected_direction="older",
        )
    assert exc_info.value.code == "CURSOR_AUTH_MISMATCH"

    with pytest.raises(CursorInvalidError) as exc_info:
        decode_cursor(
            token,
            expected_actor_ref="user:1",
            expected_auth_version=3,
            expected_query_hash="abc123",
            expected_epoch=6,
            expected_deletion_revision=2,
            expected_direction="older",
        )
    assert exc_info.value.code == "CURSOR_EPOCH_STALE"

    with pytest.raises(CursorInvalidError):
        decode_cursor(
            token[:-2] + "AA",
            expected_actor_ref="user:1",
            expected_auth_version=3,
            expected_query_hash="abc123",
            expected_epoch=5,
            expected_deletion_revision=2,
            expected_direction="older",
        )


def test_measured_stream_gap_keeps_absolute_context_and_does_not_join_text():
    from src.apps.core.business_logs.text_search import stream_event_end

    gap = _make_event(seq=10, stored_offset=13, source_offset=13, record_type="gap",
                      attrs={"gap_size": 256, "observed_from_ms": 1, "observed_to_ms": 4}, body=b"")
    end = stream_event_end(gap)
    assert end == 269
    events = [_make_event(seq=9, stored_offset=10, body=b"old"), gap,
              _make_event(seq=11, stored_offset=end, body=b"new end\n")]
    assert search_events_literal(events, "oldnew")[0] == []
    hits, scanned, partial = search_events_literal(events, "end")
    assert partial and scanned == 11
    assert [(h.line_start, h.match_start, h.seq_start) for h in hits] == [("269", "273", "11")]


def test_text_search_cross_frame_crlf_cr_ansi_and_gap():
    events = [
        _make_event(seq=41, stored_offset=8000, body=b"CUDA \x1b[31mOutOf"),
        _make_event(seq=42, stored_offset=8015, body=b"MemoryError\x1b[0m\r"),
        _make_event(seq=43, stored_offset=8031, body="\nnext 中文line\r".encode("utf-8")),
        _make_event(seq=44, stored_offset=8048, body=b"62% retry\r78% done\n"),
        # 缺口两侧不能拼接出 "AB"
        _make_event(seq=45, stored_offset=8067, body=b"A"),
        _make_event(seq=46, stored_offset=8068, record_type="gap", body=b""),
        _make_event(seq=47, stored_offset=8100, body=b"B\n"),
    ]
    hits, scanned, truncated = search_events_literal(events, "MemoryError")
    assert truncated and scanned > 0  # explicit gap prevents complete coverage
    assert len(hits) == 1
    assert hits[0].seq_start == "41"
    assert hits[0].seq_end == "42"
    assert "OutOfMemoryError" in hits[0].text

    # 中文检索
    zh_hits, _, _ = search_events_literal(events, "中文")
    assert len(zh_hits) == 1
    assert zh_hits[0].text == "next 中文line"

    # CR 进度刷新可命中且保留 refresh_index（seq 43 以单独 \r 结尾，故 62% retry 为 refresh_index=1）
    cr_hits, _, _ = search_events_literal(events, "retry")
    assert len(cr_hits) == 1
    assert cr_hits[0].refresh_index == 1

    # 跨 gap 禁止匹配
    gap_hits, _, _ = search_events_literal(events, "AB")
    assert gap_hits == []


def test_django_db_adapter_dedup_conflict_deletion_and_purge():
    adapter = DjangoDBLogAdapter()
    scope = LogScope(owner="training", scope_id="proj-1")
    eid1 = str(uuid.uuid4())
    eid2 = str(uuid.uuid4())
    t1 = datetime(2026, 12, 30, 8, 0, 0, tzinfo=timezone.utc)
    t2 = t1 + timedelta(seconds=10)

    ev1 = _make_event(event_id=eid1, body=b"A" * 500, seq=1, occurred_at=t1)
    ev2 = _make_event(event_id=eid2, body=b"B" * 500, seq=2, occurred_at=t2)
    res = adapter.write_batch([ev1, ev2], epoch=1)
    assert [i.status for i in res.items] == ["accepted", "accepted"]
    assert DjangoLogBlock.objects.count() == 1
    assert DjangoLogBlock.objects.first().codec == "zstd"

    # 重复写入相同内容返回 duplicate，篡改摘要返回 conflict
    dup_res = adapter.write_batch([ev1], epoch=1)
    assert dup_res.items[0].status == "duplicate"
    ev1_bad = _make_event(event_id=eid1, body=b"CHANGED" * 50, seq=1, occurred_at=t1)
    bad_res = adapter.write_batch([ev1_bad], epoch=1)
    assert bad_res.items[0].status == "conflict"

    # resource_time 规则只隐藏 cutoff_at 严格早于阈值的指定资源
    create_deletion_rule(
        scope,
        LogDeletionSelector(selector_type="resource_time", kind="output", resource_ref="job-1:exec-1", cutoff_at=t2),
        created_by="admin",
    )
    rules = active_deletion_rules("training", "proj-1", ("output",))
    assert event_is_deleted(ev1, rules) is True
    assert event_is_deleted(ev2, rules) is False

    page = adapter.query(scope, LogQueryFilter(execution_id="exec-1", direction="newer"), rules=rules, limit=10)
    assert [e.event_id for e in page.events] == [eid2]

    # 物理删除混合块中 ev1，ev2 仍须完好可读且块重写有效
    purged, count = adapter.purge(
        scope,
        LogDeletionSelector(selector_type="event", kind="output", event_id=eid1),
    )
    assert purged is True and count == 1
    assert DjangoLogRecord.objects.count() == 1
    after = adapter.query(scope, LogQueryFilter(execution_id="exec-1", direction="newer"), rules=(), limit=10)
    assert len(after.events) == 1 and after.events[0].body == b"B" * 500


def test_clickhouse_adapter_contract_with_mock_http():
    seen_requests: list[httpx.Request] = []
    stored_rows: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_requests.append(request)
        query = request.url.params.get("query", "")
        if query.startswith("INSERT INTO"):
            assert request.url.params.get("async_insert") == "0"
            for line in request.content.decode("utf-8").splitlines():
                if line.strip():
                    stored_rows.append(json.loads(line))
            # 模拟重复分片，验证查询端按 identity + part_no 去重
            stored_rows.append(stored_rows[-1])
            return httpx.Response(200, text="")
        if query.startswith("SELECT"):
            body = "\n".join(json.dumps(r) for r in stored_rows) + "\n"
            return httpx.Response(200, text=body)
        return httpx.Response(200, text="")

    profile = ProfileSnapshot(
        id=str(uuid.uuid4()),
        driver="clickhouse",
        endpoint="http://ch.local:8123",
        database_name="tenon",
        tenant_ref=None,
        credential_ref=None,
        tls_profile=None,
        revision=1,
        enabled=True,
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = ClickHouseLogAdapter(profile, http_client=client)
    ev = _make_event(owner="training", scope_id="p1", seq=10, body=b"line-ch\n")
    res = adapter.write_batch([ev], epoch=2)
    assert res.all_durable_or_staged

    qres = adapter.scan_execution(LogScope("training", "p1"), "exec-1", rules=())
    assert len(qres.events) == 1
    assert qres.events[0].body == b"line-ch\n"
    assert qres.events[0].seq == 10


def test_victorialogs_adapter_stream_fields_seq_key_and_retention_check():
    captured_docs: list[dict] = []
    captured_params: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_params.append(dict(request.url.params))
        if request.url.path == "/metrics":
            return httpx.Response(200, text='flag{name="insert.maxLineSizeBytes", value="262144", is_set="false"} 1\n'
                                  'flag{name="retentionPeriod", value="30d", is_set="true"} 1\n'
                                  'flag{name="futureRetention", value="2d", is_set="false"} 1\n')
        if request.url.path == "/insert/jsonline":
            assert request.url.params["_stream_fields"] == "owner,kind,stderr" or request.url.params["_stream_fields"] == "owner,kind,stream"
            for line in request.content.decode("utf-8").splitlines():
                if line.strip():
                    captured_docs.append(json.loads(line))
            return httpx.Response(204)
        if request.url.path == "/select/logsql/query":
            assert "seq_key:string_range(" in request.url.params["query"]
            return httpx.Response(200, text="\n".join(json.dumps(d) for d in captured_docs) + "\n")
        return httpx.Response(404)

    profile = ProfileSnapshot(
        id=str(uuid.uuid4()),
        driver="victorialogs",
        endpoint="http://vl.local:9428",
        database_name=None,
        tenant_ref="0:0",
        credential_ref=None,
        tls_profile=None,
        revision=1,
        enabled=True,
    )
    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = VictoriaLogsAdapter(profile, retention_days=30, http_client=client)

    now = datetime.now(timezone.utc)
    fresh = _make_event(owner="training", scope_id="p1", seq=0, occurred_at=now, body=b"ok")
    stale = _make_event(owner="training", scope_id="p1", seq=1, occurred_at=now - timedelta(days=60), body=b"old")
    res = adapter.write_batch([fresh, stale], epoch=3)
    assert res.items[0].status == "accepted"
    assert res.items[1].status == "failed"
    assert res.items[1].error_code == "RETENTION_WINDOW_EXCEEDED"
    assert captured_docs[0]["seq_key"] == "00000000000000000000"

    qres = adapter.scan_execution(LogScope("training", "p1"), "exec-1", rules=(), seq_from=0, seq_to=10)
    assert len(qres.events) == 1
    assert qres.events[0].body == b"ok"
    assert adapter.purge(LogScope("training", "p1"), LogDeletionSelector("time", "output", cutoff_at=now)) == (False, 0)
