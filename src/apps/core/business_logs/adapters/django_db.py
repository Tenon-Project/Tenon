"""Django DB 默认业务日志适配器（压缩正文块 + 分离检索索引）。"""
from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timezone
from hashlib import sha256
import time
from typing import Sequence
import uuid

from django.db import transaction
from django.db.models import Count, Q
import zstandard

from src.apps.core.business_logs.adapters.base import AdapterError, AdapterQueryResult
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
)
from src.apps.core.business_logs.deletion import (
    DeletionRuleSnapshot,
    build_django_exclude_q,
)
from src.apps.core.business_logs.models import DjangoLogBlock, DjangoLogRecord

MAX_DECOMPRESSED_BLOCK_BYTES = 8 * 1024 * 1024
_ZSTD_COMPRESS_MIN_BYTES = 128


def _compress_block(raw: bytes) -> tuple[str, bytes]:
    """使用低等级 zstd 压缩块；压缩后无收益则回落 raw。"""
    if len(raw) < _ZSTD_COMPRESS_MIN_BYTES:
        return "raw", raw
    compressor = zstandard.ZstdCompressor(level=1)
    compressed = compressor.compress(raw)
    if len(compressed) < len(raw):
        return "zstd", compressed
    return "raw", raw


def _decompress_block(block: DjangoLogBlock) -> bytes:
    """按块元数据解压并校验长度与 SHA-256 摘要。"""
    if block.original_len < 0 or block.original_len > MAX_DECOMPRESSED_BLOCK_BYTES:
        raise AdapterError("BLOCK_LIMIT_EXCEEDED", "log block exceeds decompression limit")
    raw_bytes = bytes(block.payload)
    if block.codec == "zstd":
        decompressor = zstandard.ZstdDecompressor()
        data = decompressor.decompress(raw_bytes, max_output_size=max(block.original_len, 1))
    elif block.codec == "raw":
        data = raw_bytes
    else:
        raise AdapterError("BLOCK_CODEC_INVALID", f"unsupported codec: {block.codec}")
    if len(data) != block.original_len:
        raise AdapterError("BLOCK_CORRUPTED", "decompressed block length mismatch")
    if sha256(data).hexdigest() != block.checksum:
        raise AdapterError("BLOCK_CORRUPTED", "decompressed block checksum mismatch")
    return data


def _same_event_identity(existing: DjangoLogRecord, incoming: LogEventV1) -> bool:
    """判断重复 event_id 的关键不可变字段是否一致。"""
    return (
        existing.digest == incoming.digest
        and existing.kind == incoming.kind
        and existing.resource_type == incoming.resource_type
        and existing.resource_id == incoming.resource_id
        and existing.execution_id == incoming.execution_id
        and existing.stream == incoming.stream
        and existing.seq == incoming.seq
        and existing.source_offset == incoming.source_offset
        and existing.stored_offset == incoming.stored_offset
        and existing.record_type == incoming.record_type
        and existing.byte_len == incoming.byte_len
    )


class DjangoDBLogAdapter:
    """基于当前 Django 主数据库（SQLite/PostgreSQL/OceanBase）的默认日志适配器。"""

    driver = "django"

    def capabilities(self) -> BackendCapabilities:
        return BackendCapabilities(
            driver="django",
            query=True,
            append=True,
            purge=True,
            supports_seq_range=True,
            retention_days=None,
        )

    def probe(self) -> ProbeResult:
        started = time.perf_counter()
        try:
            DjangoLogRecord.objects.values("id")[:1].exists()
            return ProbeResult(
                read=True,
                write=True,
                purge=True,
                latency_ms=int((time.perf_counter() - started) * 1000),
            )
        except Exception:
            return ProbeResult(
                read=False,
                write=False,
                purge=False,
                error_code="DJANGO_DB_ERROR",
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

        results: dict[int, BatchItemResult] = {}
        seen_in_batch: dict[tuple[str, str, str], LogEventV1] = {}
        unique_indices: list[int] = []

        for idx, ev in enumerate(events):
            prev = seen_in_batch.get(ev.identity_key)
            if prev is not None:
                if (
                    prev.digest == ev.digest
                    and prev.seq == ev.seq
                    and prev.source_offset == ev.source_offset
                    and prev.stored_offset == ev.stored_offset
                    and prev.resource_id == ev.resource_id
                ):
                    results[idx] = BatchItemResult(ev.event_id, "duplicate")
                else:
                    results[idx] = BatchItemResult(ev.event_id, "conflict", error_code="EVENT_CONFLICT")
                continue
            seen_in_batch[ev.identity_key] = ev
            unique_indices.append(idx)

        with transaction.atomic():
            existing_map: dict[tuple[str, str, str], DjangoLogRecord] = {}
            by_scope: dict[tuple[str, str], list[uuid.UUID]] = defaultdict(list)
            for idx in unique_indices:
                ev = events[idx]
                by_scope[(ev.owner, ev.scope_id)].append(uuid.UUID(ev.event_id))
            for (owner, scope_id), id_list in by_scope.items():
                for row in DjangoLogRecord.objects.filter(
                    owner=owner,
                    scope_id=scope_id,
                    event_id__in=id_list,
                ):
                    existing_map[(row.owner, row.scope_id, str(row.event_id))] = row

            to_insert: list[tuple[int, LogEventV1]] = []
            for idx in unique_indices:
                ev = events[idx]
                existing = existing_map.get(ev.identity_key)
                if existing is not None:
                    if _same_event_identity(existing, ev):
                        results[idx] = BatchItemResult(ev.event_id, "duplicate")
                    else:
                        results[idx] = BatchItemResult(ev.event_id, "conflict", error_code="EVENT_CONFLICT")
                else:
                    to_insert.append((idx, ev))

            # 按 (owner, scope_id, execution_id, stream) 分组封块
            groups: dict[tuple[str, str, str | None, str | None], list[tuple[int, LogEventV1]]] = defaultdict(list)
            for item in to_insert:
                ev = item[1]
                groups[(ev.owner, ev.scope_id, ev.execution_id, ev.stream)].append(item)

            blocks_to_create: list[DjangoLogBlock] = []
            records_to_create: list[DjangoLogRecord] = []

            def bounded_groups():
                for group in groups.values():
                    batch = []
                    size = 0
                    for item in group:
                        if batch and size + item[1].byte_len > 65536:
                            yield batch
                            batch, size = [], 0
                        batch.append(item)
                        size += item[1].byte_len
                    if batch:
                        yield batch

            for group_items in bounded_groups():
                buf = bytearray()
                slices: list[tuple[int, LogEventV1, int, int]] = []
                for idx, ev in group_items:
                    if ev.byte_len == 0:
                        slices.append((idx, ev, 0, 0))
                    else:
                        start = len(buf)
                        buf.extend(ev.body)
                        slices.append((idx, ev, start, ev.byte_len))

                block_obj: DjangoLogBlock | None = None
                if buf:
                    raw = bytes(buf)
                    codec, payload = _compress_block(raw)
                    block_obj = DjangoLogBlock(
                        id=uuid.uuid4(),
                        codec=codec,
                        original_len=len(raw),
                        payload=payload,
                        checksum=sha256(raw).hexdigest(),
                    )
                    blocks_to_create.append(block_obj)

                for idx, ev, start, length in slices:
                    records_to_create.append(
                        DjangoLogRecord(
                            id=uuid.uuid4(),
                            owner=ev.owner,
                            scope_id=ev.scope_id,
                            kind=ev.kind,
                            event_id=uuid.UUID(ev.event_id),
                            occurred_at=ev.occurred_at,
                            resource_type=ev.resource_type,
                            resource_id=ev.resource_id,
                            execution_id=ev.execution_id,
                            stream=ev.stream,
                            seq=ev.seq,
                            digest=ev.digest,
                            schema_version=ev.schema_version,
                            accepted_at=ev.accepted_at,
                            actor_ref=ev.actor_ref,
                            record_type=ev.record_type,
                            attrs=ev.attrs,
                            block=block_obj if length > 0 else None,
                            block_start=start,
                            byte_len=length,
                            source_offset=ev.source_offset,
                            stored_offset=ev.stored_offset,
                        )
                    )
                    results[idx] = BatchItemResult(ev.event_id, "accepted")

            if blocks_to_create:
                DjangoLogBlock.objects.bulk_create(blocks_to_create, batch_size=256)
            if records_to_create:
                DjangoLogRecord.objects.bulk_create(records_to_create, batch_size=256)

        ordered = tuple(results[i] for i in range(len(events)))
        return BatchResult(items=ordered, backend_epoch=epoch, driver=self.driver)

    def _base_queryset(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        rules: Sequence[DeletionRuleSnapshot],
    ):
        qs = DjangoLogRecord.objects.filter(owner=scope.owner, scope_id=scope.scope_id)
        if query_filter.event_id:
            qs = qs.filter(event_id=query_filter.event_id)
        if scope.kinds:
            qs = qs.filter(kind__in=scope.kinds)
        if query_filter.kinds:
            qs = qs.filter(kind__in=query_filter.kinds)
        if scope.allowed_resource_ids is not None:
            qs = qs.filter(resource_id__in=scope.allowed_resource_ids)
        if scope.allowed_execution_ids is not None:
            qs = qs.filter(execution_id__in=scope.allowed_execution_ids)
        if query_filter.resource_type:
            qs = qs.filter(resource_type=query_filter.resource_type)
        if query_filter.resource_id:
            qs = qs.filter(resource_id=query_filter.resource_id)
        if query_filter.execution_id:
            qs = qs.filter(execution_id=query_filter.execution_id)
        if query_filter.stream:
            qs = qs.filter(stream=query_filter.stream)
        if query_filter.actor_ref:
            qs = qs.filter(actor_ref=query_filter.actor_ref)
        if query_filter.time_from is not None:
            qs = qs.filter(occurred_at__gte=query_filter.time_from)
        if query_filter.time_to is not None:
            qs = qs.filter(occurred_at__lt=query_filter.time_to)
        if query_filter.accepted_before is not None:
            qs = qs.filter(accepted_at__lte=query_filter.accepted_before)
        if query_filter.seq_from is not None:
            qs = qs.filter(seq__gte=query_filter.seq_from)
        if query_filter.seq_to is not None:
            qs = qs.filter(seq__lt=query_filter.seq_to)
        exclude_q = build_django_exclude_q(rules)
        if exclude_q:
            qs = qs.exclude(exclude_q)
        return qs

    def _hydrate_records(self, rows: Sequence[DjangoLogRecord], *, include_body: bool) -> list[LogEventV1]:
        block_cache: dict[uuid.UUID, bytes] = {}
        if include_body:
            needed_ids = {row.block_id for row in rows if row.block_id is not None and row.byte_len > 0}
            if needed_ids:
                for block in DjangoLogBlock.objects.filter(id__in=needed_ids):
                    block_cache[block.id] = _decompress_block(block)

        events: list[LogEventV1] = []
        for row in rows:
            if include_body and row.byte_len > 0 and row.block_id is not None:
                data = block_cache[row.block_id]
                body = data[row.block_start : row.block_start + row.byte_len]
                digest = row.digest
                if compute_body_digest(body) != digest:
                    raise AdapterError("RECORD_DIGEST_MISMATCH", "record body digest mismatch")
            else:
                body = b""
                digest = compute_body_digest(b"") if not include_body else row.digest
            events.append(
                LogEventV1(
                    schema_version=row.schema_version,
                    event_id=str(row.event_id),
                    owner=row.owner,
                    scope_id=row.scope_id,
                    kind=row.kind,
                    occurred_at=row.occurred_at,
                    accepted_at=row.accepted_at,
                    resource_type=row.resource_type,
                    resource_id=row.resource_id,
                    actor_ref=row.actor_ref,
                    execution_id=row.execution_id,
                    stream=row.stream,
                    seq=row.seq,
                    source_offset=row.source_offset,
                    stored_offset=row.stored_offset,
                    record_type=row.record_type,  # type: ignore[arg-type]
                    body=body,
                    digest=digest,
                    attrs=dict(row.attrs or {}),
                )
            )
        return events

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
        qs = self._base_queryset(scope, query_filter, rules)
        if as_of and not query_filter.execution_id:
            as_of_dt = datetime.fromisoformat(as_of.replace("Z", "+00:00")).astimezone(timezone.utc)
            qs = qs.filter(occurred_at__lte=as_of_dt)

        is_output = bool(query_filter.execution_id)
        if is_output:
            if after_key and len(after_key) >= 2:
                k_seq = int(after_key[0])
                k_eid = after_key[1]
                if query_filter.direction == "older":
                    qs = qs.filter(Q(seq__lt=k_seq) | (Q(seq=k_seq) & Q(event_id__lt=uuid.UUID(k_eid))))
                else:
                    qs = qs.filter(Q(seq__gt=k_seq) | (Q(seq=k_seq) & Q(event_id__gt=uuid.UUID(k_eid))))
            if query_filter.direction in {"older", "tail"}:
                qs = qs.order_by("-seq", "-event_id")
            else:
                qs = qs.order_by("seq", "event_id")
        else:
            if after_key and len(after_key) >= 2:
                k_ts = datetime.fromisoformat(after_key[0].replace("Z", "+00:00")).astimezone(timezone.utc)
                k_eid = uuid.UUID(after_key[1])
                if query_filter.direction == "older":
                    qs = qs.filter(Q(occurred_at__lt=k_ts) | (Q(occurred_at=k_ts) & Q(event_id__lt=k_eid)))
                else:
                    qs = qs.filter(Q(occurred_at__gt=k_ts) | (Q(occurred_at=k_ts) & Q(event_id__gt=k_eid)))
            if query_filter.direction in {"older", "tail"}:
                qs = qs.order_by("-occurred_at", "-event_id")
            else:
                qs = qs.order_by("occurred_at", "event_id")

        needs_post_filter = bool(
            query_filter.attr_filters or (query_filter.contains_field and query_filter.contains_text)
        )
        fetch_limit = max(limit * 4, 200) if needs_post_filter else limit + 1
        rows = list(qs[:fetch_limit])
        has_more_raw = len(rows) > limit if not needs_post_filter else len(rows) == fetch_limit
        if not needs_post_filter:
            rows = rows[:limit]
        events = self._hydrate_records(rows, include_body=query_filter.include_body or bool(query_filter.contains_field == "body"))
        if needs_post_filter:
            matched: list[LogEventV1] = []
            for ev in events:
                if _matches_in_memory_filters(ev, query_filter):
                    matched.append(ev)
                    if len(matched) >= limit + 1:
                        break
            has_more = len(matched) > limit or has_more_raw
            events = matched[:limit]
        else:
            has_more = has_more_raw

        if query_filter.direction == "tail":
            events = list(reversed(events))
        return AdapterQueryResult(events=tuple(events), has_more=has_more, partial=False)

    def lookup_migration_events(self, events: Sequence[LogEventV1]) -> list[LogEventV1]:
        grouped: dict[tuple[str, str], list[str]] = defaultdict(list)
        for event in events:
            grouped[(event.owner, event.scope_id)].append(event.event_id)
        predicate = Q()
        for (owner, scope_id), ids in grouped.items():
            predicate |= Q(owner=owner, scope_id=scope_id, event_id__in=ids)
        if not grouped:
            return []
        return self._hydrate_records(list(DjangoLogRecord.objects.filter(predicate)), include_body=True)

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
        allowed_dims = {"kind", "resource_type", "resource_id", "actor_ref", "stream", "record_type"}
        dims = [d for d in dimensions if d in allowed_dims]
        qs = self._base_queryset(scope, query_filter, rules)
        if not dims:
            return (AggregateBucket(dimensions={}, count=qs.count()),)
        rows = qs.values(*dims).annotate(cnt=Count("id")).order_by(*dims)
        return tuple(
            AggregateBucket(dimensions={d: row[d] for d in dims}, count=int(row["cnt"]))
            for row in rows
        )

    def purge(
        self,
        scope: LogScope,
        selector: LogDeletionSelector,
    ) -> tuple[bool, int]:
        """物理删除记录并重写混合正文块中仍存活的数据片。"""
        with transaction.atomic():
            qs = DjangoLogRecord.objects.filter(
                owner=scope.owner,
                scope_id=scope.scope_id,
                kind=selector.kind,
            )
            if selector.selector_type == "time" and selector.cutoff_at is not None:
                qs = qs.filter(occurred_at__lt=selector.cutoff_at)
            elif selector.selector_type == "event" and selector.event_id is not None:
                qs = qs.filter(event_id=uuid.UUID(selector.event_id))
            elif selector.selector_type == "resource" and selector.resource_ref is not None:
                qs = qs.filter(resource_id=selector.resource_ref)
            elif (
                selector.selector_type == "resource_time"
                and selector.resource_ref is not None
                and selector.cutoff_at is not None
            ):
                qs = qs.filter(resource_id=selector.resource_ref, occurred_at__lt=selector.cutoff_at)

            doomed_rows = list(qs.select_for_update())
            if not doomed_rows:
                return True, 0
            affected_block_ids = {r.block_id for r in doomed_rows if r.block_id is not None}
            deleted_count = len(doomed_rows)
            DjangoLogRecord.objects.filter(id__in=[r.id for r in doomed_rows]).delete()

            for block_id in affected_block_ids:
                survivors = list(
                    DjangoLogRecord.objects.select_for_update().filter(block_id=block_id).order_by("block_start")
                )
                block = DjangoLogBlock.objects.select_for_update().filter(id=block_id).first()
                if block is None:
                    continue
                if not survivors:
                    block.delete()
                    continue
                raw = _decompress_block(block)
                new_buf = bytearray()
                updates: list[tuple[DjangoLogRecord, int]] = []
                for surv in survivors:
                    start = len(new_buf)
                    new_buf.extend(raw[surv.block_start : surv.block_start + surv.byte_len])
                    updates.append((surv, start))
                new_raw = bytes(new_buf)
                codec, payload = _compress_block(new_raw)
                block.codec = codec
                block.original_len = len(new_raw)
                block.payload = payload
                block.checksum = sha256(new_raw).hexdigest()
                block.save(update_fields=["codec", "original_len", "payload", "checksum"])
                for surv, new_start in updates:
                    if surv.block_start != new_start:
                        surv.block_start = new_start
                        surv.save(update_fields=["block_start"])
            return True, deleted_count


def _matches_in_memory_filters(ev: LogEventV1, qf: LogQueryFilter) -> bool:
    for key, expected in (qf.attr_filters or {}).items():
        if ev.attrs.get(key) != expected:
            return False
    if qf.contains_field and qf.contains_text:
        needle = qf.contains_text.lower()
        if qf.contains_field == "body":
            if needle not in ev.body.decode("utf-8", errors="replace").lower():
                return False
        else:
            val = ev.attrs.get(qf.contains_field)
            if val is None or needle not in str(val).lower():
                return False
    return True
