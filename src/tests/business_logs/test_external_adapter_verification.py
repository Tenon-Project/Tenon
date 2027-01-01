"""Verify bounded aggregate, migration readback, and VictoriaLogs wire-size guard."""
from dataclasses import replace
from datetime import datetime, timezone
import json
import uuid

import httpx
import pytest

from src.apps.core.business_logs.adapters.base import AdapterError, AdapterQueryResult, aggregate_paginated
from src.apps.core.business_logs.adapters.victorialogs import VictoriaLogsAdapter, _event_to_vl_doc, MAX_VL_JSON_LINE_BYTES
from src.apps.core.business_logs.contracts import LogEventV1, LogQueryFilter, LogScope
from src.apps.core.business_logs.migration_service import MigrationError, _verify_migration_target
from src.apps.core.business_logs.routing import ProfileSnapshot


def event(body=b'x'):
    stamp = datetime.now(timezone.utc)
    return LogEventV1(event_id=str(uuid.uuid4()), owner='audit', scope_id='verification', kind='operation',
                      resource_type='job', resource_id='r', occurred_at=stamp, accepted_at=stamp, body=body)


def wire_size(ev):
    return len(json.dumps(_event_to_vl_doc(ev), ensure_ascii=False, separators=(',', ':')).encode()) + 1


def flag_response(size=262144, retention='7d', future='2d'):
    return httpx.Response(200, text=f'flag{{name="insert.maxLineSizeBytes", value="{size}", is_set="true"}} 1\n'
                          f'flag{{name="retentionPeriod", value="{retention}", is_set="true"}} 1\n'
                          f'flag{{name="futureRetention", value="{future}", is_set="true"}} 1\n')


def test_victorialogs_limits_probe_is_cached_by_profile_revision_and_fails_closed():
    calls = []
    def handler(request):
        calls.append(request.url.path)
        if request.url.path == '/metrics':
            return flag_response(size=65536) if calls.count('/metrics') == 1 else httpx.Response(403)
        return httpx.Response(200)
    profile = ProfileSnapshot(str(uuid.uuid4()), 'victorialogs', 'http://localhost', None, None, None, None, 1, True)
    client = httpx.Client(transport=httpx.MockTransport(handler))
    first=VictoriaLogsAdapter(profile, http_client=client)
    second=VictoriaLogsAdapter(profile, http_client=client)
    small, large=event(),event(b'x'*70000)
    assert first.write_batch([small,large],epoch=1).items[1].error_code == 'RECORD_TOO_LARGE'
    assert second.write_batch([small],epoch=1).items[0].status=='accepted'
    assert calls==['/metrics','/insert/jsonline','/insert/jsonline']
    unknown=VictoriaLogsAdapter(replace(profile,revision=2),http_client=client)
    for _ in range(3):
        item=unknown.write_batch([small],epoch=1).items[0]
        assert item.status=='failed' and item.retryable and item.error_code=='VL_WRITE_LIMITS_UNKNOWN'
    assert calls[-1]=='/metrics' and calls.count('/metrics')==2
    assert not unknown.capabilities().append


def test_victorialogs_wire_limit_prevents_silent_success_for_mixed_batch():
    payloads = []
    def handler(request):
        if request.url.path == '/metrics':
            return flag_response()
        payloads.extend(request.content.splitlines())
        return httpx.Response(200)
    profile = ProfileSnapshot(str(uuid.uuid4()), 'victorialogs', 'http://localhost', None, None, None, None, 1, True)
    adapter = VictoriaLogsAdapter(profile, http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    edge = event(b'x' * 261000)
    edge = replace(edge, body=b'x' * (261000 + MAX_VL_JSON_LINE_BYTES - wire_size(edge)), digest='')
    above = replace(event(edge.body), body=edge.body + b'x', digest='')
    assert wire_size(edge) == MAX_VL_JSON_LINE_BYTES and wire_size(above) == MAX_VL_JSON_LINE_BYTES + 1
    events = [event(b'\xff' + '中'.encode() * 100000), edge, event('中'.encode() * 60000), above,
              event(b'\xff' + b'x'*150000)]
    items = adapter.write_batch(events, epoch=1).items
    assert [item.status for item in items] == ['failed', 'accepted', 'accepted', 'failed', 'accepted']
    assert [items[i].error_code for i in (0, 3)] == ['RECORD_TOO_LARGE'] * 2
    assert all(items[i].retryable for i in (0, 3))
    assert {json.loads(line)['event_id'] for line in payloads} == {e.event_id for e in (events[1], events[2], events[4])}
    assert all(len(line)+1 <= MAX_VL_JSON_LINE_BYTES for line in payloads)


def test_aggregate_rejects_exhausted_budget_instead_of_false_complete_count():
    class Adapter:
        def query(self, *args, **kwargs):
            return AdapterQueryResult((event(),), has_more=True)
    with pytest.raises(AdapterError) as error:
        aggregate_paginated(Adapter(), LogScope('audit', 'verification'), LogQueryFilter(), (), ('kind',), max_pages=1)
    assert error.value.code == 'AGGREGATE_PARTIAL'


def test_verify_target_requires_actual_match_and_explicit_missing():
    source = event(b'exact')
    class Adapter:
        driver = 'clickhouse'
        rows = [source]
        def lookup_migration_events(self, events):
            return self.rows
    adapter = Adapter()
    assert _verify_migration_target(adapter, [source]) == [source]
    adapter.rows = [replace(source, body=b'corrupt', digest='')]
    with pytest.raises(MigrationError) as mismatch:
        _verify_migration_target(adapter, [source])
    assert mismatch.value.code == 'VERIFY_EVENT_MISMATCH'
    adapter.rows = []
    with pytest.raises(MigrationError) as missing:
        _verify_migration_target(adapter, [source])
    assert missing.value.code == 'VERIFY_EVENT_MISSING'
