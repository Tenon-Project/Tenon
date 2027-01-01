"""ClickHouse 业务日志适配器（MergeTree 直接批量 INSERT，async_insert=0）。"""
from __future__ import annotations

import base64
from collections import defaultdict
from datetime import datetime, timezone
import json
from itertools import product
import time
from typing import Any, Sequence

import httpx

from src.apps.core.business_logs.adapters.base import (
    AdapterError,
    AdapterQueryResult,
    AdapterUnavailableError,
    CredentialResolver,
    default_credential_resolver,
    aggregate_paginated,
)
from src.apps.core.business_logs.contracts import (
    AggregateBucket,
    BackendCapabilities,
    BatchItemResult,
    BatchResult,
    MAX_EVENT_BODY_BYTES,
    LogDeletionSelector,
    LogEventV1,
    LogQueryFilter,
    LogScope,
    ProbeResult,
    compute_body_digest,
)
from src.apps.core.business_logs.deletion import DeletionRuleSnapshot, event_is_deleted
from src.apps.core.business_logs.routing import ProfileSnapshot

MAX_PART_BYTES = 256 * 1024
EVENTS_TABLE = "business_events"
OUTPUT_TABLE = "business_output"
# Terminal capture summaries have no stream, sequence or physical offsets.
# Old MergeTree rows used zero placeholders; real in-stream gaps always specify stdout/stderr.
_UNSEQUENCED_CAPTURE = "(record_type = 'gap' AND stream = '' AND seq = 0)"


def _clickhouse_ddl(database: str) -> tuple[str, str]:
    db = _validate_ident(database or "default")
    cols = """
        owner LowCardinality(String),
        scope_id String,
        kind LowCardinality(String),
        event_id UUID,
        occurred_at DateTime64(6,'UTC'),
        accepted_at DateTime64(6,'UTC'),
        schema_version UInt16,
        resource_type LowCardinality(String),
        resource_id String,
        actor_ref String,
        execution_id String,
        stream LowCardinality(String),
        seq UInt64,
        part_no UInt32,
        source_offset UInt64,
        stored_offset UInt64,
        record_type LowCardinality(String),
        body String,
        byte_len UInt64,
        digest FixedString(64),
        attrs String
    """
    return (
        f"CREATE TABLE IF NOT EXISTS {db}.{EVENTS_TABLE} ({cols}) "
        "ENGINE = MergeTree PARTITION BY toYYYYMM(occurred_at) "
        "ORDER BY (owner, scope_id, kind, occurred_at, event_id, part_no)",
        f"CREATE TABLE IF NOT EXISTS {db}.{OUTPUT_TABLE} ({cols}) "
        "ENGINE = MergeTree PARTITION BY toYYYYMM(occurred_at) "
        "ORDER BY (owner, scope_id, execution_id, seq, part_no, event_id)",
    )


def _validate_ident(ident: str) -> str:
    if not ident or not all(ch.isalnum() or ch == "_" for ch in ident):
        raise AdapterError("INVALID_IDENTIFIER", f"invalid ClickHouse identifier: {ident!r}")
    return ident


def _split_event_parts(ev: LogEventV1) -> list[tuple[int, str]]:
    """把事件正文按有界分片编码为可逆文本（优先 UTF-8，含非法字节时 base64 封装）。"""
    body = ev.body
    if not body:
        return [(0, "")]
    parts: list[tuple[int, str]] = []
    part_no = 0
    for start in range(0, len(body), MAX_PART_BYTES):
        chunk = body[start : start + MAX_PART_BYTES]
        try:
            text = chunk.decode("utf-8", errors="strict")
            encoded = ("__b64__:" + base64.b64encode(chunk).decode("ascii")) if text.startswith("__b64__:") else text
        except UnicodeDecodeError:
            encoded = "__b64__:" + base64.b64encode(chunk).decode("ascii")
        parts.append((part_no, encoded))
        part_no += 1
    return parts


def _decode_part_body(encoded: str) -> bytes:
    if encoded.startswith("__b64__:"):
        return base64.b64decode(encoded[8:].encode("ascii"), validate=True)
    return encoded.encode("utf-8")


def _table_for_event(ev: LogEventV1) -> str:
    return OUTPUT_TABLE if ev.execution_id else EVENTS_TABLE


def _event_to_rows(ev: LogEventV1) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    parts = _split_event_parts(ev)
    attrs_json = json.dumps(ev.attrs, ensure_ascii=False, separators=(",", ":"))
    for part_no, body_str in parts:
        rows.append(
            {
                "owner": ev.owner,
                "scope_id": ev.scope_id,
                "kind": ev.kind,
                "event_id": ev.event_id,
                "occurred_at": ev.occurred_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f"),
                "accepted_at": ev.accepted_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f"),
                "schema_version": ev.schema_version,
                "resource_type": ev.resource_type,
                "resource_id": ev.resource_id,
                "actor_ref": ev.actor_ref or "",
                "execution_id": ev.execution_id or "",
                "stream": ev.stream or "",
                "seq": int(ev.seq) if ev.seq is not None else 0,
                "part_no": part_no,
                "source_offset": int(ev.source_offset) if ev.source_offset is not None else 0,
                "stored_offset": int(ev.stored_offset) if ev.stored_offset is not None else 0,
                "record_type": ev.record_type,
                "body": body_str,
                "byte_len": ev.byte_len,
                "digest": ev.digest,
                "attrs": attrs_json,
            }
        )
    return rows


def _reassemble_rows(raw_rows: Sequence[dict[str, Any]]) -> list[LogEventV1]:
    """按 (owner, scope_id, event_id, part_no) 去重后重组完整事件。"""
    grouped: dict[tuple[str, str, str], dict[int, dict[str, Any]]] = defaultdict(dict)
    for row in raw_rows:
        identity = (str(row["owner"]), str(row["scope_id"]), str(row["event_id"]))
        part_no = int(row.get("part_no", 0))
        existing = grouped[identity].get(part_no)
        if existing is not None:
            if existing.get("digest") != row.get("digest"):
                raise AdapterError("EVENT_CONFLICT", "conflicting duplicate part in ClickHouse")
            continue
        grouped[identity][part_no] = row

    events: list[LogEventV1] = []
    for parts in grouped.values():
        ordered_nos = sorted(parts.keys())
        first = parts[ordered_nos[0]]
        digest = str(first.get("digest", ""))
        expected_len = int(first["byte_len"])
        expected_count = max(1, (expected_len + MAX_PART_BYTES - 1) // MAX_PART_BYTES)
        if not 0 <= expected_len <= MAX_EVENT_BODY_BYTES or ordered_nos != list(range(expected_count)):
            raise AdapterError("EVENT_PART_INCOMPLETE", "ClickHouse event parts missing")
        candidates = []
        for no in ordered_nos:
            encoded = str(parts[no].get("body", ""))
            literal = encoded.encode("utf-8")
            if encoded.startswith("__b64__:"):
                # At most four old chunks may have an unescaped marker prefix.
                try:
                    decoded = _decode_part_body(encoded)
                except (UnicodeError, ValueError):
                    decoded = literal
                candidates.append((decoded, literal) if decoded != literal else (literal,))
            else:
                candidates.append((literal,))
        body = next(
            (raw for choice in product(*candidates)
             if len(raw := b"".join(choice)) == expected_len and compute_body_digest(raw) == digest),
            None,
        )
        if body is None:
            raise AdapterError("EVENT_PART_INCOMPLETE", "ClickHouse reassembled event digest mismatch")
        occurred = datetime.fromisoformat(str(first["occurred_at"]).replace(" ", "T")).replace(tzinfo=timezone.utc)
        accepted = datetime.fromisoformat(str(first["accepted_at"]).replace(" ", "T")).replace(tzinfo=timezone.utc)
        exec_id = str(first.get("execution_id") or "") or None
        stream = str(first.get("stream") or "") or None
        is_seq_type = exec_id is not None and not (first.get("record_type") == "gap" and stream is None and int(first["seq"]) == 0)
        seq_val = int(first["seq"]) if is_seq_type else None
        src_off = int(first["source_offset"]) if is_seq_type else None
        sto_off = int(first["stored_offset"]) if is_seq_type else None
        attrs_raw = first.get("attrs") or "{}"
        attrs = json.loads(attrs_raw) if isinstance(attrs_raw, str) else dict(attrs_raw)
        events.append(
            LogEventV1(
                schema_version=int(first.get("schema_version", 1)),
                event_id=str(first["event_id"]),
                owner=str(first["owner"]),
                scope_id=str(first["scope_id"]),
                kind=str(first["kind"]),
                occurred_at=occurred,
                accepted_at=accepted,
                resource_type=str(first["resource_type"]),
                resource_id=str(first["resource_id"]),
                actor_ref=str(first.get("actor_ref") or "") or None,
                execution_id=exec_id,
                stream=stream,
                seq=seq_val,
                source_offset=src_off,
                stored_offset=sto_off,
                record_type=str(first.get("record_type", "event")),  # type: ignore[arg-type]
                body=body,
                digest=digest,
                attrs=attrs,
            )
        )
    return events


class ClickHouseLogAdapter:
    """基于 HTTP 接口的 ClickHouse 业务日志适配器。"""

    driver = "clickhouse"

    def __init__(
        self,
        profile: ProfileSnapshot,
        *,
        credential_resolver: CredentialResolver = default_credential_resolver,
        timeout: float = 10.0,
        http_client: object | None = None,
    ) -> None:
        if not profile.endpoint:
            raise AdapterError("ENDPOINT_MISSING", "ClickHouse endpoint is required")
        self._endpoint = profile.endpoint.rstrip("/")
        self._database = _validate_ident(profile.database_name or "default")
        self._auth = credential_resolver(profile.credential_ref)
        self._verify = True if (profile.tls_profile or "") != "insecure" else False
        self._timeout = timeout
        self._client = http_client

    def _request(self, method: str, *, params: dict[str, Any], content: bytes | None = None) -> httpx.Response:
        try:
            if self._client is not None:
                return self._client.request(  # type: ignore[union-attr]
                    method,
                    self._endpoint,
                    params=params,
                    content=content,
                    auth=self._auth,
                    timeout=self._timeout,
                )
            with httpx.Client(timeout=self._timeout, verify=self._verify, follow_redirects=False) as client:
                return client.request(
                    method,
                    self._endpoint,
                    params=params,
                    content=content,
                    auth=self._auth,
                )
        except httpx.TimeoutException as exc:
            raise AdapterUnavailableError("WRITE_TIMEOUT", "ClickHouse request timed out") from exc
        except httpx.HTTPError as exc:
            raise AdapterUnavailableError("BACKEND_UNAVAILABLE", "ClickHouse request failed") from exc

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            driver="clickhouse",
            query=True,
            append=True,
            purge=True,
            supports_seq_range=True,
            retention_days=None,
        )

    def ensure_schema(self) -> None:
        for ddl in _clickhouse_ddl(self._database):
            resp = self._request("POST", params={"query": ddl})
            if resp.status_code >= 400:
                raise AdapterError("SCHEMA_INIT_FAILED", f"ClickHouse DDL failed ({resp.status_code})")

    def probe(self) -> ProbeResult:
        started = time.perf_counter()
        try:
            resp = self._request("POST", params={"query": "SELECT 1", "database": self._database})
            ok = resp.status_code == 200
            return ProbeResult(
                read=ok,
                write=ok,
                purge=ok,
                error_code="" if ok else f"HTTP_{resp.status_code}",
                latency_ms=int((time.perf_counter() - started) * 1000),
            )
        except AdapterUnavailableError as exc:
            return ProbeResult(
                read=False,
                write=False,
                purge=False,
                error_code=exc.code,
                latency_ms=int((time.perf_counter() - started) * 1000),
            )

    def write_batch(
        self,
        events: Sequence[LogEventV1],
        *,
        epoch: int,
    ) -> BatchResult:
        if not events:
            return BatchResult(items=(), backend_epoch=epoch, driver=self.driver)
        by_table: dict[str, list[tuple[int, LogEventV1]]] = defaultdict(list)
        for idx, ev in enumerate(events):
            by_table[_table_for_event(ev)].append((idx, ev))

        results: dict[int, BatchItemResult] = {}
        for table, entries in by_table.items():
            lines: list[str] = []
            for _, ev in entries:
                for row in _event_to_rows(ev):
                    lines.append(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            payload = ("\n".join(lines) + "\n").encode("utf-8")
            query = f"INSERT INTO {self._database}.{table} FORMAT JSONEachRow"
            try:
                resp = self._request(
                    "POST",
                    params={"query": query, "async_insert": "0"},
                    content=payload,
                )
            except AdapterUnavailableError as exc:
                for idx, ev in entries:
                    results[idx] = BatchItemResult(ev.event_id, "failed", error_code=exc.code, retryable=True)
                continue
            if 200 <= resp.status_code < 300:
                for idx, ev in entries:
                    results[idx] = BatchItemResult(ev.event_id, "accepted")
            else:
                retryable = resp.status_code >= 500 or resp.status_code == 429
                code = f"CH_HTTP_{resp.status_code}"
                for idx, ev in entries:
                    results[idx] = BatchItemResult(ev.event_id, "failed", error_code=code, retryable=retryable)

        return BatchResult(
            items=tuple(results[i] for i in range(len(events))),
            backend_epoch=epoch,
            driver=self.driver,
        )

    def _build_where(
        self,
        scope: LogScope,
        qf: LogQueryFilter,
    ) -> tuple[str, dict[str, str]]:
        clauses = ["owner = {owner:String}", "scope_id = {scope_id:String}"]
        params: dict[str, str] = {
            "param_owner": scope.owner,
            "param_scope_id": scope.scope_id,
        }
        if qf.event_id:
            clauses.append("event_id = {event:UUID}")
            params["param_event"] = qf.event_id
        for column, values in (("resource_id", scope.allowed_resource_ids), ("execution_id", scope.allowed_execution_ids)):
            if values is not None:
                keys = []
                for idx, value in enumerate(values):
                    key = f"allowed_{column}_{idx}"
                    keys.append("{" + key + ":String}")
                    params["param_" + key] = value
                clauses.append(f"{column} IN ({','.join(keys)})" if keys else "0")
        kinds = tuple(k for k in qf.kinds if k in scope.kinds) if qf.kinds and scope.kinds else qf.kinds or scope.kinds
        if qf.kinds and scope.kinds and not kinds:
            clauses.append("0")
        elif kinds:
            keys = []
            for idx, value in enumerate(kinds):
                key = f"kind_{idx}"
                keys.append("{" + key + ":String}")
                params["param_" + key] = value
            clauses.append(f"kind IN ({','.join(keys)})")
        if qf.resource_type:
            clauses.append("resource_type = {resource_type:String}")
            params["param_resource_type"] = qf.resource_type
        if qf.resource_id:
            clauses.append("resource_id = {resource_id:String}")
            params["param_resource_id"] = qf.resource_id
        if qf.execution_id:
            clauses.append("execution_id = {execution_id:String}")
            params["param_execution_id"] = qf.execution_id
        if qf.stream:
            clauses.append("stream = {stream:String}")
            params["param_stream"] = qf.stream
        if qf.actor_ref:
            clauses.append("actor_ref = {actor_ref:String}")
            params["param_actor_ref"] = qf.actor_ref
        if qf.time_from is not None:
            clauses.append("occurred_at >= {time_from:DateTime64(6,'UTC')}")
            params["param_time_from"] = qf.time_from.strftime("%Y-%m-%d %H:%M:%S.%f")
        if qf.time_to is not None:
            clauses.append("occurred_at < {time_to:DateTime64(6,'UTC')}")
            params["param_time_to"] = qf.time_to.strftime("%Y-%m-%d %H:%M:%S.%f")
        accepted_before = qf.accepted_before
        if accepted_before is not None:
            clauses.append("accepted_at <= {accepted_before:DateTime64(6,'UTC')}")
            params["param_accepted_before"] = accepted_before.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        if qf.seq_from is not None or qf.seq_to is not None:
            clauses.append(f"NOT {_UNSEQUENCED_CAPTURE}")
        if qf.seq_from is not None:
            clauses.append("seq >= {seq_from:UInt64}")
            params["param_seq_from"] = str(qf.seq_from)
        if qf.seq_to is not None:
            clauses.append("seq < {seq_to:UInt64}")
            params["param_seq_to"] = str(qf.seq_to)
        return " AND ".join(clauses), params

    def query(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        *,
        rules: Sequence[DeletionRuleSnapshot],
        limit: int,
        after_key: tuple[str, ...] | None = None,
        as_of: str | None = None,
    ) -> AdapterQueryResult:
        is_output = bool(query_filter.execution_id)
        table = OUTPUT_TABLE if is_output else EVENTS_TABLE
        where_sql, params = self._build_where(scope, query_filter)
        if as_of:
            where_sql += " AND occurred_at <= {snapshot:DateTime64(6,'UTC')}"
            params["param_snapshot"] = datetime.fromisoformat(as_of).strftime("%Y-%m-%d %H:%M:%S.%f")
        if after_key:
            op = ">" if query_filter.direction == "newer" else "<"
            field = "seq" if is_output else "occurred_at"
            marker = "{edge:UInt64}" if is_output else "{edge:DateTime64(6,'UTC')}"
            where_sql += f" AND ({field}, toString(event_id)) {op} ({marker}, {{edge_id:String}})"
            params["param_edge"] = after_key[0] if is_output else datetime.fromisoformat(after_key[0]).strftime("%Y-%m-%d %H:%M:%S.%f")
            params["param_edge_id"] = after_key[1]
        order_dir = "ASC" if query_filter.direction == "newer" else "DESC"
        order_by = (
            f"seq {order_dir}, toString(event_id) {order_dir}, part_no ASC"
            if is_output
            else f"occurred_at {order_dir}, toString(event_id) {order_dir}, part_no ASC"
        )
        for idx, rule in enumerate(rules):
            if (rule.owner, rule.scope_id) != (scope.owner, scope.scope_id):
                continue
            prefix = f"deleted_{idx}"
            matches = ["kind = {" + prefix + "_kind:String}"]
            params[f"param_{prefix}_kind"] = rule.kind
            if rule.selector_type == "event":
                matches.append("event_id = {" + prefix + "_event:UUID}")
                params[f"param_{prefix}_event"] = str(rule.event_id)
            elif rule.selector_type in {"resource", "resource_time"}:
                ref = "{" + prefix + "_ref:String}"
                matches.append(
                    f"(resource_id = {ref} OR concat(resource_type, ':', resource_id) = {ref} OR "
                    f"(execution_id != '' AND (concat(resource_id, ':', execution_id) = {ref} OR "
                    f"concat(resource_type, ':', resource_id, ':', execution_id) = {ref})))"
                )
                params[f"param_{prefix}_ref"] = str(rule.resource_ref)
            if rule.cutoff_at is not None:
                matches.append("occurred_at < {" + prefix + "_cutoff:DateTime64(6,'UTC')}")
                params[f"param_{prefix}_cutoff"] = rule.cutoff_at.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
            where_sql += " AND NOT (" + " AND ".join(matches) + ")"

        key_field = "seq" if is_output else "occurred_at"
        name = f"{self._database}.{table}"
        visible_events = (
            f"SELECT event_id FROM {name} WHERE {where_sql} GROUP BY event_id "
            f"ORDER BY min({key_field}) {order_dir}, toString(event_id) {order_dir} LIMIT {int(limit) + 1}"
        )
        sql = (
            f"SELECT owner, scope_id, kind, event_id, occurred_at, accepted_at, schema_version, "
            f"resource_type, resource_id, actor_ref, execution_id, stream, seq, part_no, "
            f"source_offset, stored_offset, record_type, body, byte_len, digest, attrs "
            f"FROM {name} WHERE {where_sql} AND event_id IN ({visible_events}) "
            f"ORDER BY {order_by} FORMAT JSONEachRow"
        )
        req_params = {"query": sql, "database": self._database, **params}
        resp = self._request("POST", params=req_params)
        if resp.status_code >= 400:
            raise AdapterUnavailableError(f"CH_HTTP_{resp.status_code}", "ClickHouse query failed")
        raw_rows = [json.loads(line) for line in resp.text.splitlines() if line.strip()]
        events = [ev for ev in _reassemble_rows(raw_rows) if ev.in_window(scope, query_filter, after_key, as_of) and not event_is_deleted(ev, rules)]
        if query_filter.direction in {"older", "tail"}:
            events.sort(
                key=(lambda e: e.sort_key_output()) if is_output else (lambda e: e.sort_key_audit()),
                reverse=True,
            )
        else:
            events.sort(key=(lambda e: e.sort_key_output()) if is_output else (lambda e: e.sort_key_audit()))
        has_more = len(events) > limit
        events = events[:limit]
        if query_filter.direction == "tail":
            events = list(reversed(events))
        return AdapterQueryResult(events=tuple(events), has_more=has_more, partial=False)

    def migration_page(self, cursor, limit, *, accepted_through=None, time_from=None, time_to=None, kinds=()):
        index = int(cursor.get("table", 0))
        table = (EVENTS_TABLE, OUTPUT_TABLE)[index]
        name = f"{self._database}.{table}"
        key = "(owner, scope_id, toString(event_id))"
        params = {"database": self._database}
        predicates = []
        if cursor.get("key"):
            owner, scope, eid = cursor["key"]
            predicates.append(f"{key} > ({{owner:String}}, {{scope:String}}, {{eid:String}})")
            params.update(param_owner=owner, param_scope=scope, param_eid=eid)
        for field, op, value in (("accepted_at", "<=", accepted_through), ("occurred_at", ">=", time_from), ("occurred_at", "<", time_to)):
            if value is not None:
                parameter = f"bound_{len(predicates)}"
                predicates.append(f"{field} {op} {{{parameter}:DateTime64(6,'UTC')}}")
                params[f"param_{parameter}"] = value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S.%f")
        if kinds:
            keys = []
            for idx, kind in enumerate(kinds):
                parameter = f"kind_{idx}"
                keys.append("{" + parameter + ":String}")
                params[f"param_{parameter}"] = kind
            predicates.append(f"kind IN ({','.join(keys)})")
        where = " AND ".join(predicates) or "1"
        params["query"] = (
            f"SELECT * FROM {name} WHERE {where} AND {key} IN ("
            f"SELECT owner, scope_id, toString(event_id) FROM {name} WHERE {where} "
            f"GROUP BY owner, scope_id, toString(event_id) ORDER BY {key} LIMIT {int(limit)}) "
            f"ORDER BY {key}, part_no FORMAT JSONEachRow"
        )
        response = self._request("POST", params=params)
        if response.status_code >= 400:
            raise AdapterUnavailableError(f"CH_HTTP_{response.status_code}", "ClickHouse migration query failed")
        events = _reassemble_rows([json.loads(line) for line in response.text.splitlines() if line.strip()])
        if len(events) == limit:
            return events, {"table": index, "key": list(events[-1].identity_key)}
        return events, ({"table": 1} if index == 0 else None)

    def lookup_migration_events(self, events: Sequence[LogEventV1]) -> list[LogEventV1]:
        result = []
        by_table = defaultdict(list)
        for event in events:
            by_table[_table_for_event(event)].append(event)
        for table, items in by_table.items():
            clauses = []
            params = {"database": self._database}
            for idx, event in enumerate(items):
                clauses.append(f"(owner = {{owner_{idx}:String}} AND scope_id = {{scope_{idx}:String}} AND event_id = {{event_{idx}:UUID}})")
                params.update({
                    f"param_owner_{idx}": event.owner, f"param_scope_{idx}": event.scope_id,
                    f"param_event_{idx}": event.event_id,
                })
            name = f"{self._database}.{table}"
            params["query"] = (
                f"SELECT DISTINCT * FROM {name} WHERE {' OR '.join(clauses)} "
                f"ORDER BY owner, scope_id, event_id, part_no LIMIT {len(items) * 4 + 1} FORMAT JSONEachRow"
            )
            response = self._request("POST", params=params)
            if response.status_code >= 400:
                raise AdapterUnavailableError(f"CH_HTTP_{response.status_code}", "ClickHouse verification query failed")
            rows = [json.loads(line) for line in response.text.splitlines() if line.strip()]
            seen = set()
            for row in rows:
                identity = (row["owner"], row["scope_id"], row["event_id"], row["part_no"])
                if identity in seen:
                    raise AdapterError("EVENT_CONFLICT", "conflicting ClickHouse target event parts")
                seen.add(identity)
            result.extend(_reassemble_rows(rows))
        return result

    def scan_execution(
        self,
        scope: LogScope,
        execution_id: str,
        *,
        rules: Sequence[DeletionRuleSnapshot],
        stream: str | None = None,
        seq_from: int | None = None,
        seq_to: int | None = None,
        limit: int = 1000,
    ) -> AdapterQueryResult:
        qf = LogQueryFilter(
            execution_id=execution_id,
            stream=stream,
            seq_from=seq_from,
            seq_to=seq_to,
            direction="newer",
            include_body=True,
        )
        return self.query(scope, qf, rules=rules, limit=limit)

    def aggregate(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        *,
        rules: Sequence[DeletionRuleSnapshot],
        dimensions: Sequence[str],
    ) -> tuple[AggregateBucket, ...]:
        return aggregate_paginated(self, scope, query_filter, rules, dimensions)

    def purge(
        self,
        scope: LogScope,
        selector: LogDeletionSelector,
    ) -> tuple[bool, int]:
        where_clauses = ["owner = {owner:String}", "scope_id = {scope_id:String}", "kind = {kind:String}"]
        params: dict[str, str] = {
            "param_owner": scope.owner,
            "param_scope_id": scope.scope_id,
            "param_kind": selector.kind,
        }
        if selector.selector_type == "time" and selector.cutoff_at is not None:
            where_clauses.append("occurred_at < {cutoff:DateTime64(6,'UTC')}")
            params["param_cutoff"] = selector.cutoff_at.strftime("%Y-%m-%d %H:%M:%S.%f")
        elif selector.selector_type == "event" and selector.event_id is not None:
            where_clauses.append("event_id = {event_id:UUID}")
            params["param_event_id"] = selector.event_id
        elif selector.selector_type == "resource" and selector.resource_ref is not None:
            where_clauses.append(
                "(resource_id = {resource_ref:String} OR concat(resource_type, ':', resource_id) = {resource_ref:String} OR "
                "(execution_id != '' AND (concat(resource_id, ':', execution_id) = {resource_ref:String} OR "
                "concat(resource_type, ':', resource_id, ':', execution_id) = {resource_ref:String})))"
            )
            params["param_resource_ref"] = selector.resource_ref
        elif (
            selector.selector_type == "resource_time"
            and selector.resource_ref is not None
            and selector.cutoff_at is not None
        ):
            where_clauses.append(
                "(resource_id = {resource_ref:String} OR concat(resource_type, ':', resource_id) = {resource_ref:String} OR "
                "(execution_id != '' AND (concat(resource_id, ':', execution_id) = {resource_ref:String} OR "
                "concat(resource_type, ':', resource_id, ':', execution_id) = {resource_ref:String})))"
            )
            where_clauses.append("occurred_at < {cutoff:DateTime64(6,'UTC')}")
            params["param_resource_ref"] = selector.resource_ref
            params["param_cutoff"] = selector.cutoff_at.strftime("%Y-%m-%d %H:%M:%S.%f")

        where_sql = " AND ".join(where_clauses)
        for table in (EVENTS_TABLE, OUTPUT_TABLE):
            resp = self._request(
                "POST",
                params={"query": f"DELETE FROM {self._database}.{table} WHERE {where_sql}", **params},
            )
            if resp.status_code >= 400:
                return False, 0
        # Lightweight DELETE applies a visibility mask. Disk reclamation waits
        # for background part merges; a successful HTTP response does not prove
        # physical deletion under the adapter contract.
        return False, 0
