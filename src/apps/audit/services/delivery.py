"""PostgreSQL-backed audit delivery with separate bounded ingestion and consumption.

Acknowledgement means durable acceptance, never just insertion into RAM. Business
transactions append their audit in the same transaction; independent callers use
one dedicated writer thread to coalesce acknowledgements. A consumer materializes
operation records independently of request/worker execution.
"""
from __future__ import annotations

import atexit
from concurrent.futures import Future, TimeoutError as FutureTimeout
from dataclasses import asdict
import json
from datetime import timedelta
import os
from queue import Empty, Full, Queue
import threading
import time
from uuid import UUID

from django.conf import settings
from django.core.serializers.json import DjangoJSONEncoder
from django.core.validators import validate_ipv46_address
from django.db import connection, connections, transaction, DataError, IntegrityError
from django.utils import timezone

from src.apps.audit.models import Audit, AuditDelivery, AuditExtension
from src.apps.audit.repositories.audit_repository import AuditRepository
from src.apps.core.contracts.audit import AuditRecord
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.modules.registry import default_module_registry
from src.util.logger import Log

BATCH_SIZE = 128
QUEUE_SIZE = 512
BATCH_WINDOW = 0.005
MATERIALIZE_WINDOW = 0.25
ACK_TIMEOUT = 15.0
MAX_QUEUED_RECORD_BYTES = 128 * 1024


class AuditDeliveryUnavailable(RuntimeError):
    """Durable acceptance could not be confirmed; caller must not assume success."""


def enabled() -> bool:
    """Feature gate permits staged schema-first deployment; PostgreSQL is required."""
    return bool(settings.TENON_AUDIT_DURABLE_DELIVERY and connection.vendor == "postgresql")


def operation_record(record: object) -> bool:
    return isinstance(record, AuditRecord) and (
        record.category == "operation"
        or (
            record.category not in {"access", "system", "file", "session"}
            and record.category in {item.id for item in default_module_registry.audit_categories()}
        )
    )


def envelope(event: DomainEvent) -> AuditDelivery:
    if not operation_record(event.payload):
        raise ValueError("unsupported audit delivery category")
    record = event.payload
    # Reject malformed values before acknowledging a durable event. Never
    # silently truncate the original audit payload or identifier.
    for model, fields in (
        (Audit, AuditRepository.operation_fields(record)),
        (AuditExtension, AuditRepository.extension_fields(record) or {}),
    ):
        for name, value in fields.items():
            if name == "user_id":
                continue
            field = model._meta.get_field(name)
            if isinstance(value, str) and field.max_length is not None and len(value) > field.max_length:
                raise ValueError("audit field exceeds declared length")
    if record.ip:
        validate_ipv46_address(record.ip)
    encoded = json.dumps(asdict(record), cls=DjangoJSONEncoder, ensure_ascii=False, allow_nan=False)
    row = AuditDelivery(event_id=UUID(event.event_id), occurred_at=event.occurred_at, record=json.loads(encoded))
    row.queue_bytes = len(encoded.encode("utf-8"))
    return row


def _require_synchronous_commit() -> None:
    # Receipt acknowledgement is a durability boundary, not merely SQL
    # completion. Never inherit an asynchronous session-level commit setting.
    with connection.cursor() as cursor:
        cursor.execute("SET LOCAL synchronous_commit = on")


def persist(rows: list[AuditDelivery]) -> None:
    """Durably accept an event once; PG conflict ignore is restricted to event UUID."""
    if not rows:
        return
    # The audit's receipt is durable even after deletion of its outbox row. A
    # racing duplicate may reinsert an outbox row, but materialization is a no-op.
    with transaction.atomic():
        _require_synchronous_commit()
        AuditDelivery.objects.bulk_create(rows, batch_size=BATCH_SIZE, ignore_conflicts=True)


def _due():
    return AuditDelivery.objects.select_for_update(skip_locked=True).filter(
        next_attempt_at__lte=timezone.now()).order_by("next_attempt_at", "occurred_at", "event_id")


def _materialize_locked(pending: list[AuditDelivery]) -> int:
    """Materialize the exact locked rows and remove their durable receipts."""
    from src.apps.user_manager.models import User

    if not pending:
        return 0
    already = set(Audit.objects.filter(delivery_id__in=[row.event_id for row in pending]).values_list("delivery_id", flat=True))
    entries = [(row, AuditRecord(**row.record)) for row in pending if row.event_id not in already]
    user_ids = {record.actor_id for _, record in entries if record.actor_id is not None}
    existing = set(User.objects.filter(id__in=user_ids).values_list("id", flat=True))
    audits = []
    for row, record in entries:
        fields = AuditRepository.operation_fields(record)
        # Actor may be deleted after durable acceptance; retain immutable
        # actor_snapshot and the same SET_NULL semantics as the Audit FK.
        if fields["user_id"] not in existing:
            fields["user_id"] = None
        audits.append(Audit(delivery_id=row.event_id, time=row.occurred_at, **fields))
    if audits:
        Audit.objects.bulk_create(audits, batch_size=BATCH_SIZE)
        extensions = []
        for (row, record), audit in zip(entries, audits, strict=True):
            fields = AuditRepository.extension_fields(record)
            if fields is not None:
                extensions.append(AuditExtension(audit_id=audit.pk, **fields))
        if extensions:
            AuditExtension.objects.bulk_create(extensions, batch_size=BATCH_SIZE)
    AuditDelivery.objects.filter(event_id__in=[row.event_id for row in pending]).delete()
    return len(pending)


def consume_batch(limit: int = BATCH_SIZE) -> int:
    """Lock and materialize bounded deliveries in one PG transaction.

    No intermediate acknowledgement; process death or DB failure rolls the whole
    transaction back. SKIP LOCKED makes multiple processes safe and bounded.
    """
    with transaction.atomic():
        pending = list(_due()[:limit])
        if pending:
            _require_synchronous_commit()
        return _materialize_locked(pending)


def isolate_invalid_delivery() -> None:
    """A deterministic bad row must not starve other rows; retain the exact row."""
    with transaction.atomic():
        row = _due().first()
        if row is None:
            return
        _require_synchronous_commit()
        try:
            # Lock retained in the outer transaction even when this savepoint
            # fails, so another consumer cannot cause the wrong event to defer.
            with transaction.atomic():
                _materialize_locked([row])
        except (DataError, IntegrityError, TypeError, ValueError):
            row.attempts += 1
            row.next_attempt_at = timezone.now() + timedelta(seconds=min(300, 2 ** min(8, row.attempts)))
            row.save(update_fields=["attempts", "next_attempt_at"])
            Log.error("[AuditDelivery] materialization rejected; retained event_id={} attempts={}", row.event_id, row.attempts)


class AuditDeliveryRuntime:
    """Per-process bounded threads. PostgreSQL is the durable queue and receipt."""

    def __init__(self):
        self.queue: Queue = Queue(maxsize=QUEUE_SIZE)
        self.wake = threading.Event()
        self.stop_event = threading.Event()
        self._submit_lock = threading.Lock()
        self.writer = threading.Thread(target=self._write, daemon=True, name="audit-delivery-writer")
        self.consumer = threading.Thread(target=self._consume, daemon=True, name="audit-delivery-consumer")

    def start(self) -> None:
        self.writer.start()
        self.consumer.start()

    def submit(self, row: AuditDelivery) -> None:
        future = Future()
        fallback = False
        with self._submit_lock:
            if self.stop_event.is_set():
                raise AuditDeliveryUnavailable("audit runtime stopping")
            try:
                # Oversized legitimate records take the safe durable fallback
                # instead of occupying unbounded memory in the ingress queue.
                if row.queue_bytes > MAX_QUEUED_RECORD_BYTES:
                    raise Full
                self.queue.put_nowait((row, future))
            except Full:
                fallback = True
        if fallback:
            # Saturation never drops an audit; persist the same UUID on the
            # caller connection, not the indexed Audit/AuditExtension tables.
            try:
                persist([row])
            except Exception as exc:
                Log.error("[AuditDelivery] fallback acceptance failed: {}", type(exc).__name__)
                raise AuditDeliveryUnavailable("audit durable acceptance failed") from None
            self.wake.set()
            return
        try:
            future.result(timeout=ACK_TIMEOUT)
        except FutureTimeout as exc:
            raise AuditDeliveryUnavailable("audit durable acceptance timed out") from exc

    def _write(self) -> None:
        try:
            while not self.stop_event.is_set() or not self.queue.empty():
                try:
                    first = self.queue.get(timeout=0.25)
                except Empty:
                    continue
                batch = [first]
                deadline = time.monotonic() + BATCH_WINDOW
                while len(batch) < BATCH_SIZE:
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        item = self.queue.get(timeout=remaining)
                    except Empty:
                        break
                    batch.append(item)
                try:
                    # The worker owns its thread-local database connection.
                    # Reuse it for batches; reconnect only on failure.
                    persist([row for row, _ in batch])
                except Exception as exc:
                    # All responders get an explicit failure, no successful ack
                    # for an unconfirmed commit. Do not expose payload or DB text.
                    Log.error("[AuditDelivery] durable enqueue failed: {}", type(exc).__name__)
                    connections.close_all()
                    for _, future in batch:
                        future.set_exception(AuditDeliveryUnavailable("audit durable acceptance failed"))
                else:
                    for _, future in batch:
                        future.set_result(None)
                    self.wake.set()
        finally:
            connections.close_all()

    def _consume(self) -> None:
        try:
            while not self.stop_event.is_set():
                try:
                    count = consume_batch()
                    if count < BATCH_SIZE:
                        if not count:
                            self.wake.wait(1.0)
                        self.wake.clear()
                        self.stop_event.wait(MATERIALIZE_WINDOW)
                except (DataError, IntegrityError, TypeError, ValueError) as exc:
                    # A deterministic bad record must not block all healthy
                    # records. Limit to one after a failed batch, then defer it.
                    Log.error("[AuditDelivery] batch materialization failed: {}", type(exc).__name__)
                    try:
                        isolate_invalid_delivery()
                    except Exception as retry_exc:
                        Log.error("[AuditDelivery] retry unavailable: {}", type(retry_exc).__name__)
                        connections.close_all()
                        self.stop_event.wait(1.0)
                except Exception as exc:
                    Log.error("[AuditDelivery] consumer unavailable: {}", type(exc).__name__)
                    connections.close_all()
                    self.stop_event.wait(1.0)
        finally:
            connections.close_all()

    def stop(self, timeout: float = 5.0) -> None:
        with self._submit_lock:
            self.stop_event.set()
        self.wake.set()
        self.writer.join(timeout)
        self.consumer.join(timeout)


_lock = threading.Lock()
_runtime: AuditDeliveryRuntime | None = None
_pid = 0


def _reset_after_fork() -> None:
    # Never reuse a parent's locks or background thread descriptors. Normal ASGI
    # preload creates no threads; workers start at lifespan/first request.
    global _runtime, _pid, _lock
    _runtime = None
    _pid = 0
    _lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def get_runtime() -> AuditDeliveryRuntime:
    global _runtime, _pid
    with _lock:
        if _runtime is None or _pid != os.getpid():
            _runtime = AuditDeliveryRuntime()
            _pid = os.getpid()
            _runtime.start()
        return _runtime


def start_if_enabled() -> None:
    if enabled():
        get_runtime()


def stop_if_running() -> None:
    global _runtime
    with _lock:
        runtime = _runtime if _pid == os.getpid() else None
        _runtime = None
    if runtime is not None:
        runtime.stop()


atexit.register(stop_if_running)


def deliver(event: DomainEvent) -> None:
    """Accept atomically with any active business transaction, otherwise coalesce."""
    transactional = connection.in_atomic_block or not connection.get_autocommit()
    try:
        row = envelope(event)
        if transactional:
            # Separate connection would violate rollback semantics. The business
            # transaction commit itself is the durable acceptance boundary.
            persist([row])
            return
        with _lock:
            runtime = _runtime if _pid == os.getpid() else None
        if runtime is None:
            # CLI, pre-fork application import or shutdown: accept durably without
            # creating threads. The active service replays the outbox on startup.
            persist([row])
        else:
            runtime.submit(row)
    except Exception:
        if transactional:
            # Even if an outer business caller catches an audit exception, it
            # must never commit a change with no durable required audit.
            if connection.in_atomic_block:
                transaction.set_rollback(True)
            else:
                connection.rollback()
        raise
