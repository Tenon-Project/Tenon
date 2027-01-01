"""故障暂存后台补写与路由代次安全核销。

严格遵守：
1. 短事务认领租约 ``(lease_id, lease_until, current_epoch)``。
2. 事务外访问外部适配器写入。
3. 核销时复核 ``lease_id`` 与当前路由 ``epoch`` 一致；切换后端后旧 epoch 的迟到确认
   不得删除仍待新后端补写的暂存行。
4. 切回 ``django`` 驱动时，在本地事务内将暂存事件原子转正到 ``DjangoLogBlock/Record`` 并清理暂存。
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta, timezone
from typing import Callable
import uuid

from django.db import transaction
from django.db.models import Q
from django.utils import timezone as dj_timezone

from src.apps.core.business_logs.adapters.base import LogStorageAdapter, build_adapter
from src.apps.core.business_logs.contracts import LogEventV1
from src.apps.core.business_logs.deletion import active_deletion_rules, event_is_deleted
from src.apps.core.business_logs.models import LogDelivery, LogPendingPayload, LogRouting
from src.apps.core.business_logs.routing import RoutingSnapshot, get_routing_snapshot
from src.apps.core.business_logs.staging import decode_pending_payload

DEFAULT_LEASE_SECONDS = 60
DEFAULT_BACKFILL_BATCH = 128
MAX_RETRY_BACKOFF_SECONDS = 300


@dataclass(frozen=True)
class BackfillStats:
    """一轮补写执行结果统计。"""

    claimed: int = 0
    promoted: int = 0
    skipped_deleted: int = 0
    deferred_epoch_mismatch: int = 0
    failed: int = 0
    quarantined: int = 0


def claim_due_deliveries(
    *,
    batch_size: int = DEFAULT_BACKFILL_BATCH,
    current_epoch: int,
    lease_seconds: int = DEFAULT_LEASE_SECONDS,
) -> tuple[uuid.UUID, list[tuple[LogDelivery, LogEventV1]]]:
    """在短事务内认领待补写行（支持接管过期租约与旧 epoch 遗留行）。"""
    now = dj_timezone.now().astimezone(timezone.utc)
    lease_id = uuid.uuid4()
    lease_until = now + timedelta(seconds=lease_seconds)
    claimed_pairs: list[tuple[LogDelivery, LogEventV1]] = []

    with transaction.atomic():
        candidates = list(
            LogDelivery.objects.select_for_update()
            .filter(
                Q(state="pending", next_retry_at__lte=now)
                | Q(state="leased", lease_until__lte=now)
            )
            .order_by("next_retry_at", "occurred_at", "id")[:batch_size]
        )
        if not candidates:
            return lease_id, []
        ids = [row.id for row in candidates]
        payload_map = {
            p.delivery_id: p.payload
            for p in LogPendingPayload.objects.filter(delivery_id__in=ids)
        }
        LogDelivery.objects.filter(id__in=ids).update(
            state="leased",
            lease_id=lease_id,
            lease_until=lease_until,
            target_epoch=current_epoch,
        )
        for row in candidates:
            raw = payload_map.get(row.id)
            if raw is None:
                LogDelivery.objects.filter(id=row.id, lease_id=lease_id).update(
                    state="quarantined",
                    last_error_code="PAYLOAD_MISSING",
                    lease_id=None,
                    lease_until=None,
                )
                continue
            try:
                ev = decode_pending_payload(raw)
            except Exception:
                LogDelivery.objects.filter(id=row.id, lease_id=lease_id).update(
                    state="quarantined",
                    last_error_code="PAYLOAD_CORRUPTED",
                    lease_id=None,
                    lease_until=None,
                )
                continue
            row.target_epoch = current_epoch
            row.lease_id = lease_id
            claimed_pairs.append((row, ev))
    return lease_id, claimed_pairs


def acknowledge_backfill(
    delivery_id: uuid.UUID,
    *,
    lease_id: uuid.UUID,
    claimed_epoch: int,
) -> bool:
    """在校验当前全局路由 epoch 与 lease_id 未变化后，原子清理暂存记录。"""
    with transaction.atomic():
        if LogRouting.objects.select_for_update().get(pk=1).epoch != claimed_epoch:
            return False
        deleted, _ = LogDelivery.objects.filter(
            id=delivery_id,
            state="leased",
            lease_id=lease_id,
            target_epoch=claimed_epoch,
        ).delete()
        return deleted > 0


def _release_for_retry(
    delivery_id: uuid.UUID,
    *,
    lease_id: uuid.UUID,
    attempts: int,
    error_code: str,
    permanent: bool = False,
) -> None:
    now = dj_timezone.now().astimezone(timezone.utc)
    if permanent:
        LogDelivery.objects.filter(id=delivery_id, lease_id=lease_id).update(
            state="quarantined",
            attempts=attempts + 1,
            last_error_code=error_code[:64],
            lease_id=None,
            lease_until=None,
        )
        return
    backoff = min(MAX_RETRY_BACKOFF_SECONDS, 2 ** min(attempts, 8))
    LogDelivery.objects.filter(id=delivery_id, lease_id=lease_id).update(
        state="pending",
        attempts=attempts + 1,
        next_retry_at=now + timedelta(seconds=backoff),
        last_error_code=error_code[:64],
        lease_id=None,
        lease_until=None,
    )


def run_backfill_once(
    *,
    batch_size: int = DEFAULT_BACKFILL_BATCH,
    adapter_factory: Callable[[RoutingSnapshot], LogStorageAdapter] | None = None,
) -> BackfillStats:
    """执行一轮待补写消费。"""
    routing = get_routing_snapshot(force_refresh=True)
    lease_id, pairs = claim_due_deliveries(
        batch_size=batch_size,
        current_epoch=routing.epoch,
    )
    if not pairs:
        return BackfillStats()

    adapter = adapter_factory(routing) if adapter_factory else build_adapter(routing.profile)
    # 过滤已被全局删除规则覆盖的事件（不得补写复活）
    live_pairs: list[tuple[LogDelivery, LogEventV1]] = []
    skipped_deleted = 0
    rules_cache: dict[tuple[str, str], tuple] = {}
    for row, ev in pairs:
        key = (ev.owner, ev.scope_id)
        if key not in rules_cache:
            rules_cache[key] = active_deletion_rules(ev.owner, ev.scope_id)
        if event_is_deleted(ev, rules_cache[key]):
            if acknowledge_backfill(row.id, lease_id=lease_id, claimed_epoch=routing.epoch):
                skipped_deleted += 1
            continue
        live_pairs.append((row, ev))

    if not live_pairs:
        return BackfillStats(claimed=len(pairs), skipped_deleted=skipped_deleted)

    # django 驱动：在单个本地事务内幂等转正并清理暂存
    if adapter.driver == "django":
        promoted = 0
        deferred = 0
        failed = 0
        events = [ev for _, ev in live_pairs]
        with transaction.atomic():
            latest_routing = LogRouting.objects.select_for_update().get(pk=1)
            if latest_routing.epoch != routing.epoch:
                return BackfillStats(
                    claimed=len(pairs),
                    skipped_deleted=skipped_deleted,
                    deferred_epoch_mismatch=len(live_pairs),
                )
            batch_res = adapter.write_batch(events, epoch=routing.epoch)
            for (row, _), item in zip(live_pairs, batch_res.items):
                if item.status in {"accepted", "duplicate"}:
                    deleted, _ = LogDelivery.objects.filter(
                        id=row.id,
                        state="leased",
                        lease_id=lease_id,
                        target_epoch=routing.epoch,
                    ).delete()
                    if deleted:
                        promoted += 1
                    else:
                        deferred += 1
                else:
                    _release_for_retry(
                        row.id,
                        lease_id=lease_id,
                        attempts=row.attempts,
                        error_code=item.error_code or "DJANGO_PROMOTE_FAILED",
                        permanent=not item.retryable and item.status != "conflict",
                    )
                    failed += 1
        return BackfillStats(
            claimed=len(pairs),
            promoted=promoted,
            skipped_deleted=skipped_deleted,
            deferred_epoch_mismatch=deferred,
            failed=failed,
        )

    # 外部后端：事务外批量写入，再核对 epoch 与 lease_id 后核销
    events = [ev for _, ev in live_pairs]
    batch_res = adapter.write_batch(events, epoch=routing.epoch)
    promoted = 0
    deferred = 0
    failed = 0
    quarantined = 0
    for (row, _), item in zip(live_pairs, batch_res.items):
        if item.status in {"accepted", "duplicate"}:
            if acknowledge_backfill(row.id, lease_id=lease_id, claimed_epoch=routing.epoch):
                promoted += 1
            else:
                deferred += 1
        elif item.status == "conflict":
            _release_for_retry(
                row.id,
                lease_id=lease_id,
                attempts=row.attempts,
                error_code=item.error_code or "EVENT_CONFLICT",
                permanent=True,
            )
            quarantined += 1
        else:
            permanent = not item.retryable and item.error_code not in {"RETENTION_WINDOW_EXCEEDED"}
            _release_for_retry(
                row.id,
                lease_id=lease_id,
                attempts=row.attempts,
                error_code=item.error_code or "WRITE_FAILED",
                permanent=permanent,
            )
            if permanent:
                quarantined += 1
            else:
                failed += 1
    return BackfillStats(
        claimed=len(pairs),
        promoted=promoted,
        skipped_deleted=skipped_deleted,
        deferred_epoch_mismatch=deferred,
        failed=failed,
        quarantined=quarantined,
    )
