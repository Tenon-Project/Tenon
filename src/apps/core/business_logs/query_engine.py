"""双源合并查询引擎：当前后端 + 主库暂存（LogDelivery/LogPendingPayload）统一过滤、排序、去重与分页。"""
from __future__ import annotations

from datetime import datetime, timezone
from dataclasses import replace
import time
from typing import Callable, Sequence

from django.db.models import Q

from src.apps.core.business_logs.adapters.base import (
    AdapterUnavailableError,
    LogStorageAdapter,
    build_adapter,
)
from src.apps.core.business_logs.contracts import (
    AggregateBucket,
    Coverage,
    LogEventV1,
    LogPage,
    LogQueryFilter,
    LogScope,
)
from src.apps.core.business_logs.cursor import (
    CursorPayload,
    compute_query_hash,
    decode_cursor,
    encode_cursor,
)
from src.apps.core.business_logs.deletion import (
    DeletionRuleSnapshot,
    active_deletion_rules,
    build_django_exclude_q,
    current_deletion_revision,
    event_is_deleted,
)
from src.apps.core.business_logs.models import LogDelivery, LogPendingPayload
from src.apps.core.business_logs.routing import RoutingSnapshot, get_routing_snapshot
from src.apps.core.business_logs.staging import decode_pending_payload


def _query_staged_events(
    scope: LogScope,
    qf: LogQueryFilter,
    rules: Sequence[DeletionRuleSnapshot],
    *,
    limit: int,
    after_key: tuple[str, ...] | None = None,
    as_of: str | None = None,
) -> tuple[list[LogEventV1], bool]:
    qs = LogDelivery.objects.filter(
        owner=scope.owner,
        scope_id=scope.scope_id,
        state__in=("pending", "leased"),
    )
    if qf.event_id:
        qs = qs.filter(event_id=qf.event_id)
    if scope.kinds:
        qs = qs.filter(kind__in=scope.kinds)
    if qf.kinds:
        qs = qs.filter(kind__in=qf.kinds)
    if scope.allowed_resource_ids is not None:
        qs = qs.filter(resource_id__in=scope.allowed_resource_ids)
    if scope.allowed_execution_ids is not None:
        qs = qs.filter(execution_id__in=scope.allowed_execution_ids)
    if qf.resource_type:
        qs = qs.filter(resource_type=qf.resource_type)
    if qf.resource_id:
        qs = qs.filter(resource_id=qf.resource_id)
    if qf.execution_id:
        qs = qs.filter(execution_id=qf.execution_id)
    if qf.stream:
        qs = qs.filter(stream=qf.stream)
    if qf.time_from is not None:
        qs = qs.filter(occurred_at__gte=qf.time_from)
    if qf.time_to is not None:
        qs = qs.filter(occurred_at__lt=qf.time_to)
    if qf.accepted_before is not None:
        qs = qs.filter(accepted_at__lte=qf.accepted_before)
    if qf.actor_ref:
        qs = qs.filter(actor_ref=qf.actor_ref)
    if qf.seq_from is not None:
        qs = qs.filter(seq__gte=qf.seq_from)
    if qf.seq_to is not None:
        qs = qs.filter(seq__lt=qf.seq_to)
    if as_of and not qf.execution_id:
        as_of_dt = datetime.fromisoformat(as_of.replace("Z", "+00:00")).astimezone(timezone.utc)
        qs = qs.filter(occurred_at__lte=as_of_dt)

    exclude_q = build_django_exclude_q(rules)
    if exclude_q:
        qs = qs.exclude(exclude_q)

    is_output = bool(qf.execution_id)
    if is_output:
        if after_key and len(after_key) >= 2:
            k_seq = int(after_key[0])
            k_eid = after_key[1]
            if qf.direction == "older":
                qs = qs.filter(Q(seq__lt=k_seq) | (Q(seq=k_seq) & Q(event_id__lt=k_eid)))
            else:
                qs = qs.filter(Q(seq__gt=k_seq) | (Q(seq=k_seq) & Q(event_id__gt=k_eid)))
        qs = qs.order_by("-seq", "-event_id") if qf.direction in {"older", "tail"} else qs.order_by("seq", "event_id")
    else:
        if after_key and len(after_key) >= 2:
            k_ts = datetime.fromisoformat(after_key[0].replace("Z", "+00:00")).astimezone(timezone.utc)
            k_eid = after_key[1]
            if qf.direction == "older":
                qs = qs.filter(Q(occurred_at__lt=k_ts) | (Q(occurred_at=k_ts) & Q(event_id__lt=k_eid)))
            else:
                qs = qs.filter(Q(occurred_at__gt=k_ts) | (Q(occurred_at=k_ts) & Q(event_id__gt=k_eid)))
        qs = qs.order_by("-occurred_at", "-event_id") if qf.direction in {"older", "tail"} else qs.order_by("occurred_at", "event_id")

    rows = list(qs[: limit + 1])
    has_more = len(rows) > limit
    rows = rows[:limit]
    if not rows:
        return [], False

    payload_map = {
        p.delivery_id: p.payload
        for p in LogPendingPayload.objects.filter(delivery_id__in=[r.id for r in rows])
    }
    events: list[LogEventV1] = []
    for row in rows:
        raw = payload_map.get(row.id)
        if raw is None:
            continue
        ev = decode_pending_payload(raw)
        if event_is_deleted(ev, rules):
            continue
        if qf.actor_ref and ev.actor_ref != qf.actor_ref:
            continue
        events.append(ev)
    if qf.direction == "tail":
        events.reverse()
    return events, has_more


def _sort_key_for_cursor(ev: LogEventV1, *, is_output: bool) -> tuple[str, ...]:
    if is_output:
        return (str(ev.seq if ev.seq is not None else -1), ev.event_id)
    return (ev.occurred_at.astimezone(timezone.utc).isoformat(), ev.event_id)


def query_merged(
    scope: LogScope,
    qf: LogQueryFilter,
    *,
    limit: int = 100,
    cursor_token: str | None = None,
    adapter_factory: Callable[[RoutingSnapshot], LogStorageAdapter] | None = None,
) -> LogPage:
    """合并查询当前活动后端与所属暂存记录，严格去重并校验不透明游标。"""
    bounded_limit = max(1, min(int(limit), 1000))
    routing = get_routing_snapshot()
    del_rev = current_deletion_revision(scope.owner, scope.scope_id)
    rules = active_deletion_rules(scope.owner, scope.scope_id, qf.kinds or scope.kinds)

    qhash = compute_query_hash({
        "owner": scope.owner,
        "event_id": qf.event_id,
        "allowed_resources": scope.allowed_resource_ids,
        "allowed_executions": scope.allowed_execution_ids,
        "allowed_kinds": scope.kinds,
        "scope_id": scope.scope_id,
        "kinds": sorted(qf.kinds or scope.kinds),
        "resource_type": qf.resource_type,
        "resource_id": qf.resource_id,
        "execution_id": qf.execution_id,
        "stream": qf.stream,
        "time_from": qf.time_from.isoformat() if qf.time_from else None,
        "accepted_before": qf.accepted_before.isoformat() if qf.accepted_before else None,
        "time_to": qf.time_to.isoformat() if qf.time_to else None,
        "seq_from": qf.seq_from,
        "seq_to": qf.seq_to,
        "actor_ref": qf.actor_ref,
        "contains_field": qf.contains_field,
        "contains_text": qf.contains_text,
        "attr_filters": qf.attr_filters,
    })

    after_key: tuple[str, ...] | None = None
    as_of_str: str | None = None
    if cursor_token:
        decoded = decode_cursor(
            cursor_token,
            expected_actor_ref=scope.actor_ref,
            expected_auth_version=scope.auth_version,
            expected_query_hash=qhash,
            expected_epoch=routing.epoch,
            expected_deletion_revision=del_rev,
            expected_direction=qf.direction,
        )
        after_key = decoded.sort_key
        as_of_str = decoded.as_of or None

    as_of_dt = (
        datetime.fromisoformat(as_of_str.replace("Z", "+00:00")).astimezone(timezone.utc)
        if as_of_str
        else datetime.now(timezone.utc)
    )
    if as_of_str is None:
        as_of_str = as_of_dt.isoformat()

    adapter = adapter_factory(routing) if adapter_factory else build_adapter(routing.profile)
    coverage: Coverage = "complete"
    backend_events: tuple[LogEventV1, ...] = ()
    backend_more = False
    try:
        res = adapter.query(
            scope,
            qf,
            rules=rules,
            limit=bounded_limit,
            after_key=after_key,
            as_of=as_of_str,
        )
        backend_events = res.events
        backend_more = res.has_more
        if res.partial:
            coverage = "partial"
    except AdapterUnavailableError:
        coverage = "pending_only"

    staged_events, staged_more = _query_staged_events(
        scope,
        qf,
        rules,
        limit=bounded_limit,
        after_key=after_key,
        as_of=as_of_str,
    )

    merged: dict[tuple[str, str, str], LogEventV1] = {}
    for ev in backend_events:
        if scope.permits(ev) and (not qf.event_id or ev.event_id == qf.event_id) and not event_is_deleted(ev, rules):
            merged[ev.identity_key] = ev
    for ev in staged_events:
        if scope.permits(ev) and (not qf.event_id or ev.event_id == qf.event_id) and not event_is_deleted(ev, rules):
            merged.setdefault(ev.identity_key, ev)

    is_output = bool(qf.execution_id)
    reverse = qf.direction == "older"
    items = list(merged.values())
    if qf.direction == "tail":
        items.sort(key=(lambda e: e.sort_key_output()) if is_output else (lambda e: e.sort_key_audit()))
    else:
        items.sort(
            key=(lambda e: e.sort_key_output()) if is_output else (lambda e: e.sort_key_audit()),
            reverse=reverse,
        )

    has_more = backend_more or staged_more or len(items) > bounded_limit
    if qf.direction == "tail":
        items = items[-bounded_limit:]
    else:
        items = items[:bounded_limit]

    next_cursor: str | None = None
    if has_more and items:
        edge = items[0] if qf.direction == "tail" else items[-1]
        next_cursor = encode_cursor(
            CursorPayload(
                actor_ref=scope.actor_ref,
                auth_version=scope.auth_version,
                query_hash=qhash,
                epoch=routing.epoch,
                deletion_revision=del_rev,
                direction="older" if qf.direction == "tail" else qf.direction,
                sort_key=_sort_key_for_cursor(edge, is_output=is_output),
                as_of=as_of_str,
            )
        )

    return LogPage(
        items=tuple(items),
        next_cursor=next_cursor,
        coverage=coverage,
        backend_epoch=routing.epoch,
        as_of=as_of_dt,
        has_more=has_more,
    )


def aggregate_merged(
    scope: LogScope,
    qf: LogQueryFilter,
    dimensions: Sequence[str],
    *,
    adapter_factory: Callable[[RoutingSnapshot], LogStorageAdapter] | None = None,
) -> tuple[tuple[AggregateBucket, ...], Coverage]:
    """双源去重聚合（禁止简单相加两路计数）。"""
    from collections import defaultdict

    qf = replace(qf, direction="newer", include_body=False,
                 accepted_before=qf.accepted_before or datetime.now(timezone.utc))
    dims = [d for d in dimensions if d in {"kind", "resource_type", "resource_id", "actor_ref", "stream", "record_type"}]
    counts: dict[tuple, int] = defaultdict(int)
    seen = set()
    cursor = None
    coverage: Coverage = "complete"
    deadline = time.monotonic() + 5.0
    for index in range(40):
        page = query_merged(scope, qf, limit=250, cursor_token=cursor, adapter_factory=adapter_factory)
        if page.coverage != coverage:
            coverage = page.coverage if index == 0 else "partial"
        for event in page.items:
            if event.identity_key in seen:
                continue
            seen.add(event.identity_key)
            counts[tuple(getattr(event, d, None) for d in dims)] += 1
        if not page.has_more:
            break
        if not page.next_cursor or page.next_cursor == cursor or time.monotonic() >= deadline:
            coverage = "partial"
            break
        cursor = page.next_cursor
    else:
        coverage = "partial"
    buckets = tuple(
        AggregateBucket(dimensions=dict(zip(dims, key)), count=value)
        for key, value in sorted(counts.items(), key=lambda item: tuple(str(v) for v in item[0]))
    )
    return buckets, coverage
