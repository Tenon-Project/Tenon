"""VictoriaLogs 业务日志适配器（JSON Lines 写入 + 受控 LogsQL + seq_key）。"""
from __future__ import annotations

import base64
from collections import defaultdict
from datetime import datetime, timedelta, timezone
import json
import re
import threading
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
    LogDeletionSelector,
    LogEventV1,
    LogQueryFilter,
    LogScope,
    ProbeResult,
    compute_body_digest,
    format_seq_key,
    format_seq_upper_bound,
)
from src.apps.core.business_logs.deletion import DeletionRuleSnapshot, event_is_deleted
from src.apps.core.business_logs.routing import ProfileSnapshot

MAX_VL_RECORD_BYTES = 256 * 1024
MAX_VL_JSON_LINE_BYTES = 256 * 1024
VL_LIMITS_TTL_SECONDS = 60
VL_LIMITS_FAILURE_TTL_SECONDS = 10
VL_LIMITS_MAX_PROFILES = 64
VL_LIMITS_METRICS_BYTES = 2 * 1024 * 1024
_VL_LIMITS_CACHE: dict[tuple, tuple[float, tuple[int, timedelta, timedelta] | None]] = {}
_VL_LIMITS_LOCK = threading.Lock()


def _parse_vl_duration(value: str) -> timedelta:
    units = {"ms": .001, "s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800, "y": 31536000}
    parts = re.findall(r"(\d+(?:\.\d+)?)(ms|s|m|h|d|w|y)", value)
    if not parts or "".join(number + unit for number, unit in parts) != value:
        raise ValueError("invalid VictoriaLogs retention duration")
    return timedelta(seconds=sum(float(number) * units[unit] for number, unit in parts))


def _parse_vl_limits(metrics: str) -> tuple[int, timedelta, timedelta]:
    flags = dict(re.findall(r'(?m)^flag\{name="([^"\n]+)", value="([^"\n]+)", is_set="(?:true|false)"\} 1$', metrics))
    size = int(flags["insert.maxLineSizeBytes"])
    retention = _parse_vl_duration(flags["retentionPeriod"])
    future = _parse_vl_duration(flags["futureRetention"])
    if size <= 0 or retention <= timedelta(0) or future < timedelta(0):
        raise ValueError("invalid VictoriaLogs write limits")
    return min(size, MAX_VL_JSON_LINE_BYTES), retention, future
MAX_VL_QUERY_BATCH = 1000
MAX_VL_QUERY_PAGES = 16
MAX_VL_QUERY_SCAN_SECONDS = 5
LOGSQL_MAX_STRING = "\U0010ffff"


def _lexical_sort_keys(*fields: str) -> str:
    return "".join(
        f' | format "<{field}>" as sort_{field} | replace_regexp("(?s)(.)", "x$1") at sort_{field}'
        for field in fields
    )


def _quote_logsql(value: str) -> str:
    """将用户值安全转义为 LogsQL 双引号字面量，防止注入原生查询语法。"""
    escaped = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return f'"{escaped}"'


def _encode_body(body: bytes) -> tuple[str, bool]:
    if not body:
        return "", False
    try:
        return body.decode("utf-8", errors="strict"), False
    except UnicodeDecodeError:
        return base64.b64encode(body).decode("ascii"), True


def _decode_body(text: str, is_b64: bool) -> bytes:
    if not text:
        return b""
    if is_b64:
        return base64.b64decode(text.encode("ascii"), validate=True)
    return text.encode("utf-8")


def _build_stream_fields(ev: LogEventV1) -> str:
    """流标签严格限定为登记常量 owner、kind 与固定 stream。"""
    fields = ["owner", "kind"]
    if ev.stream in {"stdout", "stderr"}:
        fields.append("stream")
    return ",".join(fields)


def _event_to_vl_doc(ev: LogEventV1) -> dict[str, Any]:
    msg, is_b64 = _encode_body(ev.body)
    doc: dict[str, Any] = {
        "_time": ev.occurred_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "_msg": msg,
        "owner": ev.owner,
        "scope_id": ev.scope_id,
        "kind": ev.kind,
        "event_id": ev.event_id,
        "accepted_at": ev.accepted_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        "schema_version": ev.schema_version,
        "resource_type": ev.resource_type,
        "resource_id": ev.resource_id,
        "actor_ref": ev.actor_ref or "",
        "execution_id": ev.execution_id or "",
        "record_type": ev.record_type,
        "byte_len": ev.byte_len,
        "digest": ev.digest,
        "body_b64": is_b64,
        "part_no": 0,
        "attrs": json.dumps(ev.attrs, ensure_ascii=False, separators=(",", ":")),
    }
    if ev.stream:
        doc["stream"] = ev.stream
    if ev.seq is not None:
        doc["seq"] = str(ev.seq)
        doc["seq_key"] = format_seq_key(ev.seq)
    if ev.source_offset is not None:
        doc["source_offset"] = str(ev.source_offset)
    if ev.stored_offset is not None:
        doc["stored_offset"] = str(ev.stored_offset)
    return doc


def _doc_to_event(doc: dict[str, Any]) -> LogEventV1:
    flag = str(doc.get("body_b64", "false")).lower()
    if flag not in {"true", "false", "1", "0"}:
        raise AdapterError("INVALID_ENCODING", "invalid body_b64 flag")
    is_b64 = flag in {"true", "1"}
    byte_len = int(doc.get("byte_len", 0))
    raw_msg = str(doc.get("_msg", ""))
    body = b"" if byte_len == 0 else _decode_body(raw_msg, is_b64)
    digest = str(doc.get("digest", ""))
    if digest and compute_body_digest(body) != digest:
        raise AdapterError("EVENT_DIGEST_MISMATCH", "VictoriaLogs event digest mismatch")
    occurred = datetime.fromisoformat(str(doc["_time"]).replace("Z", "+00:00")).astimezone(timezone.utc)
    accepted = datetime.fromisoformat(str(doc["accepted_at"]).replace("Z", "+00:00")).astimezone(timezone.utc)
    seq_raw = doc.get("seq")
    src_off = doc.get("source_offset")
    sto_off = doc.get("stored_offset")
    attrs_raw = doc.get("attrs") or "{}"
    attrs = json.loads(attrs_raw) if isinstance(attrs_raw, str) else dict(attrs_raw)
    return LogEventV1(
        schema_version=int(doc.get("schema_version", 1)),
        event_id=str(doc["event_id"]),
        owner=str(doc["owner"]),
        scope_id=str(doc["scope_id"]),
        kind=str(doc["kind"]),
        occurred_at=occurred,
        accepted_at=accepted,
        resource_type=str(doc["resource_type"]),
        resource_id=str(doc["resource_id"]),
        actor_ref=str(doc.get("actor_ref") or "") or None,
        execution_id=str(doc.get("execution_id") or "") or None,
        stream=str(doc.get("stream") or "") or None,
        seq=int(seq_raw) if seq_raw not in (None, "") else None,
        source_offset=int(src_off) if src_off not in (None, "") else None,
        stored_offset=int(sto_off) if sto_off not in (None, "") else None,
        record_type=str(doc.get("record_type", "event")),  # type: ignore[arg-type]
        body=body,
        digest=digest,
        attrs=attrs,
    )


class VictoriaLogsAdapter:
    """VictoriaLogs 业务日志适配器。"""

    driver = "victorialogs"

    def __init__(
        self,
        profile: ProfileSnapshot,
        *,
        credential_resolver: CredentialResolver = default_credential_resolver,
        retention_days: int | None = None,
        timeout: float = 10.0,
        http_client: object | None = None,
    ) -> None:
        if not profile.endpoint:
            raise AdapterError("ENDPOINT_MISSING", "VictoriaLogs endpoint is required")
        self._endpoint = profile.endpoint.rstrip("/")
        self._tenant_ref = profile.tenant_ref or ""
        self._auth = credential_resolver(profile.credential_ref)
        self._verify = True if (profile.tls_profile or "") != "insecure" else False
        self._retention_days = retention_days
        self._timeout = timeout
        self._client = http_client
        self._limits_key = (profile.id, profile.revision, self._endpoint, self._tenant_ref)

    def _headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._tenant_ref and ":" in self._tenant_ref:
            acc, proj = self._tenant_ref.split(":", 1)
            headers["AccountID"] = acc
            headers["ProjectID"] = proj
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        content: bytes | None = None,
    ) -> httpx.Response:
        url = f"{self._endpoint}{path}"
        headers = self._headers()
        if content is not None:
            headers["Content-Type"] = "application/stream+json"
        try:
            if self._client is not None:
                return self._client.request(  # type: ignore[union-attr]
                    method,
                    url,
                    params=params,
                    headers=headers,
                    content=content,
                    auth=self._auth,
                    timeout=self._timeout,
                )
            with httpx.Client(timeout=self._timeout, verify=self._verify, follow_redirects=False) as client:
                return client.request(
                    method,
                    url,
                    params=params,
                    headers=headers,
                    content=content,
                    auth=self._auth,
                )
        except httpx.TimeoutException as exc:
            raise AdapterUnavailableError("WRITE_TIMEOUT", "VictoriaLogs request timed out") from exc
        except httpx.HTTPError as exc:
            raise AdapterUnavailableError("BACKEND_UNAVAILABLE", "VictoriaLogs request failed") from exc

    def _fetch_write_limits(self) -> tuple[int, timedelta, timedelta] | None:
        """Read only the configured backend's published flags with bounded time and body size."""
        url = f"{self._endpoint}/metrics"
        timeout = min(self._timeout, 2.0)
        try:
            started = time.monotonic()
            def read(client):
                with client.stream("GET", url, headers=self._headers(), auth=self._auth, timeout=timeout) as response:
                    if response.status_code != 200:
                        return None
                    data = bytearray()
                    for chunk in response.iter_bytes():
                        if len(data) + len(chunk) > VL_LIMITS_METRICS_BYTES or time.monotonic() - started > timeout:
                            return None
                        data.extend(chunk)
                    return _parse_vl_limits(data.decode("utf-8"))
            if self._client is not None:
                return read(self._client)
            with httpx.Client(timeout=timeout, verify=self._verify, follow_redirects=False) as client:
                return read(client)
        except (httpx.HTTPError, ValueError, KeyError, OverflowError):
            return None

    def _write_limits(self) -> tuple[int, timedelta, timedelta] | None:
        # A profile revision invalidates prior guarantees. A cache miss does not use an
        # unverified default, and concurrent batches do not trigger per-event probes.
        with _VL_LIMITS_LOCK:
            now = time.monotonic()
            cached = _VL_LIMITS_CACHE.get(self._limits_key)
            if cached and cached[0] > now:
                return cached[1]
            limits = self._fetch_write_limits()
            ttl = VL_LIMITS_TTL_SECONDS if limits else VL_LIMITS_FAILURE_TTL_SECONDS
            if len(_VL_LIMITS_CACHE) >= VL_LIMITS_MAX_PROFILES:
                _VL_LIMITS_CACHE.pop(min(_VL_LIMITS_CACHE, key=lambda key: _VL_LIMITS_CACHE[key][0]))
            _VL_LIMITS_CACHE[self._limits_key] = (time.monotonic() + ttl, limits)
            return limits

    def capabilities(self) -> BackendCapabilities:
        limits = self._write_limits()
        return BackendCapabilities(
            driver="victorialogs",
            query=True,
            append=limits is not None,
            purge=False,  # VictoriaLogs 删除接口默认关闭，应用执行全局逻辑删除
            supports_seq_range=True,
            retention_days=(min(self._retention_days, limits[1].days) if self._retention_days is not None else limits[1].days) if limits else None,
            max_record_bytes=limits[0] if limits else 0,
        )

    def probe(self) -> ProbeResult:
        started = time.perf_counter()
        try:
            resp = self._request("GET", "/select/logsql/query", params={"query": "_time:1m", "limit": "1"})
            ok = resp.status_code == 200
            limits = self._write_limits() if ok else None
            return ProbeResult(
                read=ok,
                write=ok and limits is not None,
                purge=False,
                retention_days=(min(self._retention_days, limits[1].days) if self._retention_days is not None else limits[1].days) if limits else None,
                error_code=("" if limits else "VL_WRITE_LIMITS_UNKNOWN") if ok else f"HTTP_{resp.status_code}",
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

    def _preflight_validate(self, ev: LogEventV1, limits: tuple[int, timedelta, timedelta], now: datetime) -> str | None:
        if ev.byte_len > MAX_VL_RECORD_BYTES:
            return "RECORD_TOO_LARGE"
        retention = min(limits[1], timedelta(days=self._retention_days)) if self._retention_days is not None else limits[1]
        if ev.occurred_at < now - retention:
            return "RETENTION_WINDOW_EXCEEDED"
        if ev.occurred_at > now + limits[2]:
            return "FUTURE_RETENTION_WINDOW_EXCEEDED"
        return None

    def write_batch(
        self,
        events: Sequence[LogEventV1],
        *,
        epoch: int,
    ) -> BatchResult:
        if not events:
            return BatchResult(items=(), backend_epoch=epoch, driver=self.driver)
        limits = self._write_limits()
        if limits is None:
            return BatchResult(items=tuple(BatchItemResult(ev.event_id, "failed", error_code="VL_WRITE_LIMITS_UNKNOWN", retryable=True) for ev in events), backend_epoch=epoch, driver=self.driver)
        now = datetime.now(timezone.utc)
        results: dict[int, BatchItemResult] = {}
        grouped: dict[str, list[tuple[int, LogEventV1, bytes]]] = defaultdict(list)

        for idx, ev in enumerate(events):
            err = self._preflight_validate(ev, limits, now)
            if err is not None:
                results[idx] = BatchItemResult(ev.event_id, "failed", error_code=err, retryable=True)
                continue
            line = json.dumps(_event_to_vl_doc(ev), ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            if len(line) + 1 > limits[0]:
                results[idx] = BatchItemResult(ev.event_id, "failed", error_code="RECORD_TOO_LARGE", retryable=True)
                continue
            grouped[_build_stream_fields(ev)].append((idx, ev, line))

        for stream_fields, entries in grouped.items():
            payload = b"\n".join(line for _, _, line in entries) + b"\n"
            try:
                resp = self._request(
                    "POST",
                    "/insert/jsonline",
                    params={
                        "_stream_fields": stream_fields,
                        "_time_field": "_time",
                        "_msg_field": "_msg",
                    },
                    content=payload,
                )
            except AdapterUnavailableError as exc:
                for idx, ev, _ in entries:
                    results[idx] = BatchItemResult(ev.event_id, "failed", error_code=exc.code, retryable=True)
                continue
            if 200 <= resp.status_code < 300:
                for idx, ev, _ in entries:
                    results[idx] = BatchItemResult(ev.event_id, "accepted")
            else:
                retryable = resp.status_code >= 500 or resp.status_code == 429
                code = f"VL_HTTP_{resp.status_code}"
                for idx, ev, _ in entries:
                    results[idx] = BatchItemResult(ev.event_id, "failed", error_code=code, retryable=retryable)

        return BatchResult(
            items=tuple(results[i] for i in range(len(events))),
            backend_epoch=epoch,
            driver=self.driver,
        )

    def _build_logsql(self, scope: LogScope, qf: LogQueryFilter) -> str:
        parts = [f"owner:={_quote_logsql(scope.owner)}", f"scope_id:={_quote_logsql(scope.scope_id)}"]
        if qf.event_id:
            parts.append(f"event_id:={_quote_logsql(qf.event_id)}")
        for field, values in (("resource_id", scope.allowed_resource_ids), ("execution_id", scope.allowed_execution_ids)):
            if values:
                parts.append("(" + " OR ".join(f"{field}:={_quote_logsql(v)}" for v in values) + ")")
        kinds = tuple(k for k in qf.kinds if k in scope.kinds) if qf.kinds and scope.kinds else qf.kinds or scope.kinds
        if kinds:
            inner = " OR ".join(f"kind:={_quote_logsql(k)}" for k in kinds)
            parts.append(f"({inner})")
        if qf.resource_type:
            parts.append(f"resource_type:={_quote_logsql(qf.resource_type)}")
        if qf.resource_id:
            parts.append(f"resource_id:={_quote_logsql(qf.resource_id)}")
        if qf.execution_id:
            parts.append(f"execution_id:={_quote_logsql(qf.execution_id)}")
        if qf.stream:
            parts.append(f"stream:={_quote_logsql(qf.stream)}")
        if qf.actor_ref:
            parts.append(f"actor_ref:={_quote_logsql(qf.actor_ref)}")
        if qf.seq_from is not None or qf.seq_to is not None:
            lower = format_seq_key(qf.seq_from if qf.seq_from is not None else 0)
            upper = format_seq_upper_bound(qf.seq_to) if qf.seq_to is not None else format_seq_upper_bound((1 << 63))
            parts.append(f"seq_key:string_range({lower}, {upper})")
        if qf.time_from:
            parts.append(f"_time:>={qf.time_from.isoformat().replace('+00:00','Z')}")
        if qf.time_to:
            parts.append(f"_time:<{qf.time_to.isoformat().replace('+00:00','Z')}")
        accepted_before = qf.accepted_before
        if accepted_before is not None:
            stop = (accepted_before.astimezone(timezone.utc) + timedelta(microseconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            parts.append(f'accepted_at:string_range("", {_quote_logsql(stop)})')
        return " AND ".join(parts)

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
        if scope.allowed_resource_ids == () or scope.allowed_execution_ids == ():
            return AdapterQueryResult(events=())
        if scope.kinds and query_filter.kinds and not set(scope.kinds).intersection(query_filter.kinds):
            return AdapterQueryResult(events=())
        logsql = self._build_logsql(scope, query_filter)
        newer = query_filter.direction == "newer"
        is_output = bool(query_filter.execution_id)
        primary = "seq_key" if is_output else "_time"
        if as_of:
            logsql += f" AND _time:<={as_of.replace('+00:00','Z')}"

        for rule in rules:
            if (rule.owner, rule.scope_id) != (scope.owner, scope.scope_id):
                continue
            matches = [f"kind:={_quote_logsql(rule.kind)}"]
            if rule.selector_type == "event":
                matches.append(f"event_id:={_quote_logsql(str(rule.event_id))}")
            elif rule.selector_type in {"resource", "resource_time"}:
                # Compile all exact forms recognised by rule_matches_fields.
                # Excessively ambiguous colon-heavy legacy references stay on
                # the bounded Python filtering path, rather than truncating.
                ref = str(rule.resource_ref or "")
                stops = [i for i, char in enumerate(ref) if char == ":"]
                if len(stops) > 8:
                    continue
                choices = [f"resource_id:={_quote_logsql(ref)}"]
                for i in stops:
                    first, rest = ref[:i], ref[i+1:]
                    choices.append(f"(resource_type:={_quote_logsql(first)} AND resource_id:={_quote_logsql(rest)})")
                    if rest:
                        choices.append(f"(resource_id:={_quote_logsql(first)} AND execution_id:={_quote_logsql(rest)})")
                    for j in (j for j in stops if j > i):
                        resource, execution = ref[i+1:j], ref[j+1:]
                        if execution:
                            choices.append(f"(resource_type:={_quote_logsql(first)} AND resource_id:={_quote_logsql(resource)} AND execution_id:={_quote_logsql(execution)})")
                matches.append("(" + " OR ".join(choices) + ")")
            if rule.cutoff_at is not None:
                matches.append(f"_time:<{rule.cutoff_at.isoformat().replace('+00:00','Z')}")
            logsql += " AND NOT (" + " AND ".join(matches) + ")"

        def seek(edge):
            eid = _quote_logsql(edge[1])
            tie = f'event_id:string_range({eid}, "z") AND NOT event_id:={eid}' if newer else f'event_id:string_range("", {eid})'
            if is_output:
                key = format_seq_key(int(edge[0]))
                later = f'seq_key:string_range("{int(key)+1:020}", "z")' if newer else f'seq_key:string_range("", "{key}")'
                equal = f'seq_key:="{key}"'
            else:
                stamp = edge[0].replace("+00:00", "Z")
                later = f"_time:{'>' if newer else '<'}{stamp}"
                equal = f"_time:>={stamp} AND _time:<={stamp}"
            return f" AND ({later} OR ({equal} AND {tie}))"

        fetch_limit = min(max(limit * 2, 200), MAX_VL_QUERY_BATCH)
        order = "" if newer else " desc"
        edge = after_key
        dedup: dict[tuple[str, str, str], LogEventV1] = {}
        exhausted = False
        deadline = time.monotonic() + MAX_VL_QUERY_SCAN_SECONDS
        for _ in range(MAX_VL_QUERY_PAGES):
            query = logsql + (seek(edge) if edge else "")
            query += _lexical_sort_keys("event_id")
            query += f" | sort by ({primary}{order}, sort_event_id{order}) limit {fetch_limit}"
            resp = self._request("POST", "/select/logsql/query", params={"query": query, "limit": str(fetch_limit)})
            if resp.status_code >= 400:
                raise AdapterUnavailableError(f"VL_HTTP_{resp.status_code}", "VictoriaLogs query failed")
            rows = [_doc_to_event(json.loads(line)) for line in resp.text.splitlines() if line.strip()]
            for event in rows:
                if not event.in_window(scope, query_filter, after_key, as_of) or event_is_deleted(event, rules):
                    continue
                previous = dedup.setdefault(event.identity_key, event)
                if previous.digest != event.digest:
                    raise AdapterError("EVENT_CONFLICT", "conflicting duplicate event in VictoriaLogs")
            if len(rows) < fetch_limit:
                exhausted = True
                break
            if len(dedup) > limit or time.monotonic() >= deadline:
                break
            last = rows[-1]
            next_edge = (str(last.seq) if is_output else last.occurred_at.isoformat(), last.event_id)
            if next_edge == edge:
                break
            edge = next_edge

        events = list(dedup.values())
        reverse = query_filter.direction in {"older", "tail"}
        events.sort(key=(lambda e: e.sort_key_output()) if is_output else (lambda e: e.sort_key_audit()), reverse=reverse)
        has_more = len(events) > limit or not exhausted
        partial = not exhausted and len(events) <= limit
        events = events[:limit]
        if query_filter.direction == "tail":
            events = list(reversed(events))
        return AdapterQueryResult(events=tuple(events), has_more=has_more, partial=partial)

    def _migration_source_query(self, *, accepted_through=None, time_from=None, time_to=None, kinds=()):
        query = "event_id:* AND owner:* AND scope_id:* AND digest:* AND schema_version:*"
        if accepted_through is not None:
            # accepted_at is stored at fixed-width UTC microsecond precision.
            stop = (accepted_through.astimezone(timezone.utc) + timedelta(microseconds=1)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
            query += f' AND accepted_at:string_range("", {_quote_logsql(stop)})'
        if time_from is not None:
            query += f" AND _time:>={time_from.isoformat().replace('+00:00','Z')}"
        if time_to is not None:
            query += f" AND _time:<{time_to.isoformat().replace('+00:00','Z')}"
        if kinds:
            query += " AND (" + " OR ".join(f"kind:={_quote_logsql(kind)}" for kind in kinds) + ")"
        return query

    def migration_count(self, *, accepted_through=None, time_from=None, time_to=None, kinds=()):
        query = self._migration_source_query(accepted_through=accepted_through, time_from=time_from, time_to=time_to, kinds=kinds)
        query += " | stats count_uniq(owner, scope_id, event_id) as n"
        response = self._request("POST", "/select/logsql/query", params={"query": query})
        if response.status_code >= 400:
            raise AdapterUnavailableError(f"VL_HTTP_{response.status_code}", "VictoriaLogs migration count failed")
        rows = [json.loads(line) for line in response.text.splitlines() if line.strip()]
        if len(rows) != 1 or "n" not in rows[0]:
            raise AdapterError("MIGRATION_COUNT_INVALID", "VictoriaLogs migration count response invalid")
        return int(rows[0]["n"])

    def migration_page(self, cursor, limit, *, accepted_through=None, time_from=None, time_to=None, kinds=()):
        query = self._migration_source_query(accepted_through=accepted_through, time_from=time_from, time_to=time_to, kinds=kinds)
        if cursor.get("time"):
            stamp = datetime.fromisoformat(cursor["time"]).isoformat().replace("+00:00", "Z")
            if cursor.get("key"):
                eid, owner, scope = (_quote_logsql(str(value)) for value in cursor["key"])
                # UUIDs are ASCII; owner/scope identifiers may contain Unicode.
                owner_tie = f'owner:string_range({owner}, {_quote_logsql(LOGSQL_MAX_STRING)}) AND NOT owner:={owner}'
                scope_tie = f'scope_id:string_range({scope}, {_quote_logsql(LOGSQL_MAX_STRING)}) AND NOT scope_id:={scope}'
                eid_tie = f'event_id:string_range({eid}, "z") AND NOT event_id:={eid}'
                query += f" AND (_time:>{stamp} OR (_time:>={stamp} AND _time:<={stamp} AND (({eid_tie}) OR (event_id:={eid} AND (({owner_tie}) OR (owner:={owner} AND {scope_tie}))))))"
            else:
                # An older offset-based checkpoint may have been counted before
                # the source watermark was pushed down. Replay its final
                # timestamp idempotently instead of skipping eligible records.
                query += f" AND _time:>={stamp}"
        query += _lexical_sort_keys("event_id", "owner", "scope_id")
        query += f" | sort by (_time, sort_event_id, sort_owner, sort_scope_id) limit {int(limit)}"
        response = self._request("POST", "/select/logsql/query", params={"query": query})
        if response.status_code >= 400:
            raise AdapterUnavailableError(f"VL_HTTP_{response.status_code}", "VictoriaLogs migration query failed")
        rows = [_doc_to_event(json.loads(line)) for line in response.text.splitlines() if line.strip()]
        unique = {}
        for event in rows:
            previous = unique.setdefault(event.identity_key, event)
            if previous.digest != event.digest:
                raise AdapterError("EVENT_CONFLICT", "conflicting VictoriaLogs event")
        next_cursor = None
        if len(rows) == limit:
            last = rows[-1]
            next_cursor = {"time": last.occurred_at.isoformat(), "key": [last.event_id, last.owner, last.scope_id]}
            if next_cursor == cursor:
                raise AdapterError("MIGRATION_CURSOR_STALLED", "VictoriaLogs migration cursor did not advance")
        return list(unique.values()), next_cursor

    def lookup_migration_events(self, events: Sequence[LogEventV1]) -> list[LogEventV1]:
        if not events:
            return []
        clauses = [
            f"(owner:={_quote_logsql(event.owner)} AND scope_id:={_quote_logsql(event.scope_id)} AND event_id:={_quote_logsql(event.event_id)})"
            for event in events
        ]
        fields = ("_time", "_msg", "owner", "scope_id", "kind", "event_id", "accepted_at", "schema_version",
                  "resource_type", "resource_id", "actor_ref", "execution_id", "record_type", "byte_len",
                  "digest", "body_b64", "part_no", "attrs", "stream", "seq", "source_offset", "stored_offset")
        query = "(" + " OR ".join(clauses) + ") | uniq by (" + ", ".join(fields) + f") | limit {len(events) * 2 + 1}"
        response = self._request("POST", "/select/logsql/query", params={"query": query})
        if response.status_code >= 400:
            raise AdapterUnavailableError(f"VL_HTTP_{response.status_code}", "VictoriaLogs verification query failed")
        result = [_doc_to_event(json.loads(line)) for line in response.text.splitlines() if line.strip()]
        if len({event.identity_key for event in result}) != len(result):
            raise AdapterError("EVENT_CONFLICT", "conflicting VictoriaLogs target event")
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
        """VictoriaLogs 删除接口默认关闭：返回 False 表示仅完成全局逻辑删除。"""
        return False, 0
