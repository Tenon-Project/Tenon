"""主库降级暂存（LogDelivery + LogPendingPayload）与原子写入辅助。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Sequence
import uuid

from django.db import transaction
from django.utils import timezone as dj_timezone

from src.apps.core.business_logs.contracts import (
    BatchItemResult,
    LogEventV1,
)
from src.apps.core.business_logs.models import LogDelivery, LogPendingPayload


def encode_pending_payload(event: LogEventV1) -> bytes:
    """将已保护事件序列化为暂存载荷字节。"""
    return json.dumps(event.to_envelope_dict(), ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def decode_pending_payload(payload: bytes | memoryview) -> LogEventV1:
    """反序列化并校验暂存载荷。"""
    raw = bytes(payload)
    data = json.loads(raw.decode("utf-8"))
    return LogEventV1.from_envelope_dict(data)


def stage_events_atomic(
    events: Sequence[LogEventV1],
    *,
    target_epoch: int,
    reason: str,
    last_error_code: str | None = None,
) -> tuple[BatchItemResult, ...]:
    """在同一事务内将未确认事件批量写入 LogDelivery 与 LogPendingPayload。

    重复事件身份且摘要一致时返回 ``staged``（幂等）；摘要冲突时返回 ``conflict``。
    """
    if not events:
        return ()
    now = dj_timezone.now().astimezone(timezone.utc)
    results: dict[int, BatchItemResult] = {}

    with transaction.atomic():
        for idx, ev in enumerate(events):
            event_uuid = uuid.UUID(ev.event_id)
            existing = LogDelivery.objects.select_for_update().filter(
                owner=ev.owner,
                scope_id=ev.scope_id,
                event_id=event_uuid,
            ).first()
            if existing is not None:
                if existing.digest == ev.digest:
                    results[idx] = BatchItemResult(ev.event_id, "staged")
                else:
                    results[idx] = BatchItemResult(ev.event_id, "conflict", error_code="STAGING_CONFLICT")
                continue

            encoded = encode_pending_payload(ev)
            delivery = LogDelivery.objects.create(
                id=uuid.uuid4(),
                owner=ev.owner,
                scope_id=ev.scope_id,
                kind=ev.kind,
                event_id=event_uuid,
                occurred_at=ev.occurred_at,
                accepted_at=ev.accepted_at,
                actor_ref=ev.actor_ref,
                resource_type=ev.resource_type,
                resource_id=ev.resource_id,
                execution_id=ev.execution_id,
                stream=ev.stream,
                seq=ev.seq,
                digest=ev.digest,
                target_epoch=target_epoch,
                reason=reason[:32],
                state="pending",
                attempts=0,
                next_retry_at=now,
                last_error_code=(last_error_code or "")[:64] or None,
            )
            LogPendingPayload.objects.create(
                delivery=delivery,
                payload=encoded,
                byte_len=len(encoded),
            )
            results[idx] = BatchItemResult(ev.event_id, "staged")
    return tuple(results[i] for i in range(len(events)))


def pending_summary() -> tuple[int, int, datetime | None]:
    """统计当前待补写条数、字节数与最早发生时间。"""
    from django.db.models import Count, Min, Sum

    agg = LogDelivery.objects.filter(state__in=("pending", "leased")).aggregate(
        cnt=Count("id"),
        oldest=Min("occurred_at"),
    )
    byte_agg = LogPendingPayload.objects.filter(delivery__state__in=("pending", "leased")).aggregate(
        total=Sum("byte_len")
    )
    oldest = agg["oldest"]
    if oldest is not None and oldest.tzinfo is None:
        oldest = oldest.replace(tzinfo=timezone.utc)
    elif oldest is not None:
        oldest = oldest.astimezone(timezone.utc)
    return int(agg["cnt"] or 0), int(byte_agg["total"] or 0), oldest
