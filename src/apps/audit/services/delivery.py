"""基于 PostgreSQL 的审计投递：接收与消费分离且均有界。

「确认」意味着持久化受理，而不仅是写入内存。业务事务在同一事务内追加
审计；独立调用方使用专用写线程合并确认。消费者独立于请求 / Worker
执行过程物化操作记录。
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
    """无法确认持久化受理；调用方不得假定成功。"""


def enabled() -> bool:
    """功能开关允许模式先行分阶段部署；要求 PostgreSQL。"""
    return bool(settings.TENON_AUDIT_DURABLE_DELIVERY and connection.vendor == "postgresql")


def operation_record(record: object) -> bool:
    """判断记录是否属于操作类审计（含模块注册表声明的自定义类别）。"""
    return isinstance(record, AuditRecord) and (
        record.category == "operation"
        or (
            record.category not in {"access", "system", "file", "session"}
            and record.category in {item.id for item in default_module_registry.audit_categories()}
        )
    )


def envelope(event: DomainEvent) -> AuditDelivery:
    """把领域事件封装为待投递的审计信封行。

    Args:
        event: 领域事件。

    Returns:
        含序列化记录与队列字节数的待投递行。

    Raises:
        ValueError: 类别不支持、字段超出声明长度或 IP 非法时抛出。
    """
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
    """强制当前事务同步提交，确保回执确认是真实持久化边界。"""
    # Receipt acknowledgement is a durability boundary, not merely SQL
    # completion. Never inherit an asynchronous session-level commit setting.
    with connection.cursor() as cursor:
        cursor.execute("SET LOCAL synchronous_commit = on")


def persist(rows: list[AuditDelivery]) -> None:
    """持久化受理事件一次；PG 冲突忽略仅限定在事件 UUID 上。"""
    if not rows:
        return
    # The audit's receipt is durable even after deletion of its outbox row. A
    # racing duplicate may reinsert an outbox row, but materialization is a no-op.
    with transaction.atomic():
        _require_synchronous_commit()
        AuditDelivery.objects.bulk_create(rows, batch_size=BATCH_SIZE, ignore_conflicts=True)


def _due():
    """返回已到期且未被锁定的待投递行（SKIP LOCKED）。"""
    return AuditDelivery.objects.select_for_update(skip_locked=True).filter(
        next_attempt_at__lte=timezone.now()).order_by("next_attempt_at", "occurred_at", "event_id")


def _materialize_locked(pending: list[AuditDelivery]) -> int:
    """物化已锁定的精确行集并删除其持久化回执。"""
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
    from .events import stage_audits
    stage_audits("operation", audits)
    return len(pending)




def consume_batch(limit: int = BATCH_SIZE) -> int:
    """在单个 PG 事务内锁定并物化有界投递批次。

    无中间确认；进程死亡或数据库失败会回滚整个事务。
    SKIP LOCKED 使多进程消费安全且有界。
    """
    with transaction.atomic():
        pending = list(_due()[:limit])
        if pending:
            _require_synchronous_commit()
        return _materialize_locked(pending)


def isolate_invalid_delivery() -> None:
    """确定性坏行不得饿死其他行；原样保留该行并按指数退避延迟。"""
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
    """每进程有界线程组；PostgreSQL 是持久队列与回执存储。"""

    def __init__(self):
        """初始化有界队列、唤醒事件与写 / 消费线程（不启动）。"""
        self.queue: Queue = Queue(maxsize=QUEUE_SIZE)
        self.wake = threading.Event()
        self.stop_event = threading.Event()
        self._submit_lock = threading.Lock()
        self.writer = threading.Thread(target=self._write, daemon=True, name="audit-delivery-writer")
        self.consumer = threading.Thread(target=self._consume, daemon=True, name="audit-delivery-consumer")

    def start(self) -> None:
        """启动写线程与消费线程。"""
        self.writer.start()
        self.consumer.start()

    def submit(self, row: AuditDelivery) -> None:
        """提交待投递行并等待持久化确认。

        Args:
            row: 待投递审计行。

        Raises:
            AuditDeliveryUnavailable: 运行时停止、确认超时或降级受理失败时抛出。
        """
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
        """写线程主循环：时间窗内合并批量入队，失败时向全部等待者回报失败。"""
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
        """消费线程主循环：批量物化到期投递，坏行隔离后延迟重试。"""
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
        """停止接收新提交并限时等待写 / 消费线程退出。"""
        with self._submit_lock:
            self.stop_event.set()
        self.wake.set()
        self.writer.join(timeout)
        self.consumer.join(timeout)


_lock = threading.Lock()
_runtime: AuditDeliveryRuntime | None = None
_pid = 0


def _reset_after_fork() -> None:
    """fork 后重置进程级运行时状态，避免复用父进程锁与线程句柄。"""
    # Never reuse a parent's locks or background thread descriptors. Normal ASGI
    # preload creates no threads; workers start at lifespan/first request.
    global _runtime, _pid, _lock
    _runtime = None
    _pid = 0
    _lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_after_fork)


def get_runtime() -> AuditDeliveryRuntime:
    """获取（或按当前进程惰性创建）审计投递运行时。"""
    global _runtime, _pid
    with _lock:
        if _runtime is None or _pid != os.getpid():
            _runtime = AuditDeliveryRuntime()
            _pid = os.getpid()
            _runtime.start()
        return _runtime


def start_if_enabled() -> None:
    """功能启用时启动投递运行时。"""
    if enabled():
        get_runtime()


def stop_if_running() -> None:
    """停止当前进程的投递运行时（进程退出钩子）。"""
    global _runtime
    with _lock:
        runtime = _runtime if _pid == os.getpid() else None
        _runtime = None
    if runtime is not None:
        runtime.stop()


atexit.register(stop_if_running)


def deliver(event: DomainEvent) -> None:
    """在活跃业务事务内原子受理，否则经运行时合并投递。"""
    # get_autocommit() lazily opens a physical DB session. An already
    # resolved event need not take a caller session just to join the writer.
    transactional = connection.in_atomic_block or (
        not connection.get_autocommit() if connection.connection is not None
        else not connection.settings_dict["AUTOCOMMIT"]
    )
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
