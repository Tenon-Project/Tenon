"""Regression coverage for source-bounded external pagination and migration."""
from datetime import datetime, timedelta, timezone
import json
import uuid

import httpx

from src.apps.core.business_logs.adapters.clickhouse import ClickHouseLogAdapter
from src.apps.core.business_logs.adapters.victorialogs import VictoriaLogsAdapter, _event_to_vl_doc
from src.apps.core.business_logs.contracts import LogEventV1, LogQueryFilter, LogScope
from src.apps.core.business_logs.routing import ProfileSnapshot


STAMP = datetime(2026, 12, 31, 1, 2, 3, 456, tzinfo=timezone.utc)
SCOPE = LogScope("audit", "test-scope")


def profile(driver):
    return ProfileSnapshot(str(uuid.uuid4()), driver, "http://localhost", "test", None, None, None, 1, True)


def event(index):
    return LogEventV1(
        event_id=str(uuid.UUID(int=index)), owner=SCOPE.owner, scope_id=SCOPE.scope_id,
        kind="operation", resource_type="job", resource_id="r",
        occurred_at=STAMP + timedelta(seconds=index), accepted_at=STAMP,
        body=str(index).encode(),
    )


def response(events):
    return httpx.Response(200, text="\n".join(json.dumps(_event_to_vl_doc(row)) for row in events))


def test_victorialogs_same_time_seek_orders_numeric_runs_as_strings():
    queries = []

    def handler(request):
        queries.append(request.url.params["query"])
        return response([])

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        adapter = VictoriaLogsAdapter(profile("victorialogs"), http_client=client)
        eid = "182d0efc-0fb5-4fe3-886e-f8a510c4fae8"
        for direction in ("newer", "older"):
            adapter.query(SCOPE, LogQueryFilter(direction=direction), rules=(), limit=1,
                          after_key=(STAMP.isoformat(), eid))
        adapter.migration_page({"time": STAMP.isoformat(), "key": [eid, "p2", "p10"]}, 1)
    for query in queries:
        assert "event_id:string_range" in query
        assert 'replace_regexp("(?s)(.)", "x$1") at sort_event_id' in query
    assert "sort by (_time, sort_event_id)" in queries[0]
    assert "sort by (_time desc, sort_event_id desc)" in queries[1]
    assert "sort by (_time, sort_event_id, sort_owner, sort_scope_id)" in queries[2]


def test_victorialogs_duplicate_physical_rows_do_not_exhaust_logical_page():
    events = [event(index) for index in range(1, 4)]
    queries = []

    def handler(request):
        query = request.url.params["query"]
        queries.append(query)
        if len(queries) == 1:
            return response([events[0]] * 200)
        assert events[0].event_id in query
        assert "_time:>" in query
        return response(events[1:])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    result = VictoriaLogsAdapter(profile("victorialogs"), http_client=client).query(
        SCOPE, LogQueryFilter(direction="newer"), rules=(), limit=2,
    )
    assert result.events == tuple(events[:2])
    assert result.has_more and not result.partial
    assert len(queries) == 2


def test_victorialogs_migration_uses_source_watermark_and_stable_seek():
    queries = []
    first = event(1)

    def handler(request):
        query = request.url.params["query"]
        queries.append(query)
        return response([first] * 2 if len(queries) == 1 else [])

    client = httpx.Client(transport=httpx.MockTransport(handler))
    adapter = VictoriaLogsAdapter(profile("victorialogs"), http_client=client)
    rows, cursor = adapter.migration_page({}, 2, accepted_through=STAMP, kinds=("operation",))
    assert rows == [first] and cursor["key"] == [first.event_id, first.owner, first.scope_id]
    rows, cursor = adapter.migration_page(cursor, 2, accepted_through=STAMP, kinds=("operation",))
    assert rows == [] and cursor is None
    assert all('accepted_at:string_range("", "2026-12-31T01:02:03.000457Z")' in query for query in queries)
    assert first.event_id in queries[-1] and " offset " not in queries[-1]


def test_external_user_query_acceptance_boundary_is_pushed_to_each_source():
    qf = LogQueryFilter(accepted_before=STAMP, kinds=("operation",))
    ch = ClickHouseLogAdapter(profile("clickhouse"))
    where, params = ch._build_where(SCOPE, qf)
    assert "accepted_at <= {accepted_before:DateTime64(6,'UTC')}" in where
    assert params["param_accepted_before"] == "2026-12-31 01:02:03.000456"
    vl = VictoriaLogsAdapter(profile("victorialogs"))
    query = vl._build_logsql(SCOPE, qf)
    assert 'accepted_at:string_range("", "2026-12-31T01:02:03.000457Z")' in query


def test_clickhouse_migration_filters_candidates_and_payload_at_source():
    queries = []

    def handler(request):
        queries.append(dict(request.url.params))
        return httpx.Response(200, text="")

    adapter = ClickHouseLogAdapter(profile("clickhouse"), http_client=httpx.Client(transport=httpx.MockTransport(handler)))
    rows, cursor = adapter.migration_page({}, 2, accepted_through=STAMP, kinds=("operation",))
    assert rows == [] and cursor == {"table": 1}
    assert queries[0]["query"].count("accepted_at <=") == 2
    assert queries[0]["query"].count("kind IN") == 2
    assert queries[0]["param_bound_0"] == "2026-12-31 01:02:03.000456"
