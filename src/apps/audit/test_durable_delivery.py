"""审计持久化投递验收：独立写线程、事务回滚与真实 PG 崩溃重放测试。"""
from concurrent.futures import ThreadPoolExecutor
import os
import subprocess
import sys
import threading
import time
from uuid import uuid4
from datetime import timedelta

import pytest
from django.db import connection, transaction, DatabaseError
from django.test import override_settings
from django.utils import timezone

from src.apps.audit.models import Audit, AuditDelivery, AuditExtension
from src.apps.audit.services import delivery
from src.apps.core.audit.publisher import AuditPublisher
from src.apps.core.contracts.audit import AuditRecord
from src.apps.core.contracts.events import DomainEvent

pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.skipif(
    connection.vendor != "postgresql", reason="durable delivery requires PostgreSQL")]


def _event(label="delivery"):
    """构造一条用于投递测试的审计领域事件。"""
    return DomainEvent(
        event_id=str(uuid4()), event_type="audit.write", occurred_at=timezone.now(),
        actor=None, payload=AuditRecord(action_id=label, action="read", payload={"effect": "read"}),
    )


def test_business_transaction_rolls_back_accepted_audit():
    """业务事务回滚时已受理的审计投递回执一并回滚；提交后回执保留且可消费。"""
    with override_settings(TENON_AUDIT_DURABLE_DELIVERY=True):
        with pytest.raises(RuntimeError):
            with transaction.atomic():
                AuditPublisher.write(action_id="delivery.rolls_back", actor=None, payload={"test": True})
                assert AuditDelivery.objects.filter(record__action_id="delivery.rolls_back").count() == 1
                assert not Audit.objects.filter(action_id="delivery.rolls_back").exists()
                raise RuntimeError("business operation failed")
        assert not AuditDelivery.objects.filter(record__action_id="delivery.rolls_back").exists()
        with transaction.atomic():
            AuditPublisher.write(action_id="delivery.commits", actor=None, payload={"test": True})
        assert AuditDelivery.objects.filter(record__action_id="delivery.commits").count() == 1
        assert not Audit.objects.filter(action_id="delivery.commits").exists()
        assert delivery.consume_batch() == 1
        assert Audit.objects.filter(action_id="delivery.commits").count() == 1


def test_replay_uuid_is_exactly_once_and_preserves_occurrence():
    """重放同一 UUID 的事件恰好落库一次，且保留原始发生时间。"""
    event = _event()
    delivery.persist([delivery.envelope(event), delivery.envelope(event)])
    assert AuditDelivery.objects.count() == 1
    assert delivery.consume_batch() == 1
    saved = Audit.objects.get(delivery_id=event.event_id)
    assert saved.extension.payload == event.payload.payload
    assert saved.time == event.occurred_at
    delivery.persist([delivery.envelope(event)])
    assert delivery.consume_batch() == 1
    assert Audit.objects.filter(delivery_id=event.event_id).count() == 1
    assert AuditDelivery.objects.count() == 0


def test_consumer_storage_failure_rolls_back_batch_and_preserves_pending(monkeypatch):
    """消费端存储失败时整批回滚，待投递行保留以便后续重试。"""
    event = _event()
    delivery.persist([delivery.envelope(event)])
    with monkeypatch.context() as patch:
        patch.setattr(AuditExtension.objects, "bulk_create", lambda *a, **kw: (_ for _ in ()).throw(DatabaseError("fake")))
        with pytest.raises(DatabaseError):
            delivery.consume_batch()
    assert AuditDelivery.objects.filter(event_id=event.event_id).exists()
    assert not Audit.objects.filter(delivery_id=event.event_id).exists()
    assert delivery.consume_batch() == 1
    assert Audit.objects.filter(delivery_id=event.event_id).count() == 1


def test_concurrent_ack_does_not_wait_for_audit_materialization(monkeypatch):
    """并发受理回执不等待审计物化；写入线程批量合并提交，ACK 延迟保持低位。"""
    entered = threading.Event()
    release = threading.Event()
    actual_consume = delivery.consume_batch
    actual_persist = delivery.persist
    batches = []
    ack_latencies = []

    def hold_consumer(*args, **kwargs):
        """占住消费者：通知进入后等待放行再执行真实消费。"""
        entered.set()
        assert release.wait(15)
        return actual_consume(*args, **kwargs)

    def record_persist(rows):
        """记录 persist 调用：捕获 SQL 断言单提交单插入，并记录批次。"""
        from django.test.utils import CaptureQueriesContext
        with CaptureQueriesContext(connection) as captured:
            result = actual_persist(rows)
        queries = [item["sql"].upper() for item in captured]
        assert sum(item.startswith("COMMIT") for item in queries) == 1
        assert sum(item.startswith("INSERT") for item in queries) == 1
        assert all("AUDIT_DELIVERY" in item for item in queries if item.startswith("INSERT"))
        batches.append((threading.current_thread().name, len(rows)))
        return result

    monkeypatch.setattr(delivery, "consume_batch", hold_consumer)
    monkeypatch.setattr(delivery, "persist", record_persist)
    runtime = delivery.AuditDeliveryRuntime()
    runtime.start()
    count = 32
    barrier = threading.Barrier(count)
    events = [_event() for _ in range(count)]

    def submit(event):
        """并发提交：通过屏障后提交信封并记录 ACK 延迟（毫秒）。"""
        barrier.wait(15)
        started = time.perf_counter()
        runtime.submit(delivery.envelope(event))
        ack_latencies.append((time.perf_counter() - started) * 1000)

    try:
        assert entered.wait(5)
        with ThreadPoolExecutor(max_workers=count) as pool:
            list(pool.map(submit, events))
        ids = [event.event_id for event in events]
        assert AuditDelivery.objects.filter(event_id__in=ids).count() == count
        assert Audit.objects.filter(delivery_id__in=ids).count() == 0
        assert all(name == "audit-delivery-writer" for name, _ in batches)
        assert sum(n for _, n in batches) == count
        assert len(batches) < count
        print(f"Durability test: {count} concurrent receipt ACKs, {len(batches)} PG commits, batches={[n for _, n in batches]}, max_ack_ms={max(ack_latencies):.2f} while consumer blocked")
        release.set()
        deadline = time.monotonic() + 10
        while Audit.objects.filter(delivery_id__in=ids).count() != count and time.monotonic() < deadline:
            time.sleep(0.05)
        assert Audit.objects.filter(delivery_id__in=ids).count() == count
        assert AuditDelivery.objects.filter(event_id__in=ids).count() == 0
    finally:
        release.set()
        runtime.stop()


def test_serial_receipts_share_materialization_commits(monkeypatch):
    """串行提交的回执共享物化提交批次，提交次数少于事件数。"""
    ready = threading.Event()
    drained = threading.Event()
    batches = []
    consume = delivery.consume_batch
    events = [_event() for _ in range(8)]

    def measured():
        """度量消费批次：记录每批消费数量，全部排空后置位 drained。"""
        count = consume()
        if count:
            batches.append(count)
            if sum(batches) == len(events):
                drained.set()
        ready.set()
        return count

    monkeypatch.setattr(delivery, "consume_batch", measured)
    runtime = delivery.AuditDeliveryRuntime()
    runtime.start()
    try:
        assert ready.wait(5)
        for event in events:
            runtime.submit(delivery.envelope(event))
        assert drained.wait(10)
        assert len(batches) < len(events)
        assert Audit.objects.filter(delivery_id__in=[e.event_id for e in events]).count() == len(events)
        print("serial materialization batches", batches)
    finally:
        runtime.stop()


def test_real_process_death_before_ack_replays_atomic_pg_transaction():
    """真实子进程在回执删除前崩溃后，PG 事务原子回滚且可重放物化。"""
    event = _event()
    delivery.persist([delivery.envelope(event)])
    cfg = connection.settings_dict
    # Local isolated PG test database only; never inherit any production URL.
    assert str(cfg["HOST"]) in {"127.0.0.1", "localhost"}
    assert "test" in str(cfg["NAME"])
    from urllib.parse import quote
    url = "postgresql://%s:%s@%s:%s/%s" % (
        quote(cfg["USER"], safe=""), quote(cfg["PASSWORD"] or "", safe=""), cfg["HOST"], cfg["PORT"], cfg["NAME"])
    env = {**os.environ, "DATABASE_URL": url, "DJANGO_SETTINGS_MODULE": "Tenon.settings", "SKIP_READY_DB_ACCESS": "1"}
    child = '''
import os
import django
django.setup()
from django.db.models import QuerySet
from src.apps.audit.models import AuditDelivery
from src.apps.audit.services.delivery import consume_batch
original = QuerySet.delete
def kill_before_receipt(self):
    if self.model is AuditDelivery:
        os._exit(77)
    return original(self)
QuerySet.delete = kill_before_receipt
consume_batch()
raise SystemExit(90)
'''
    result = subprocess.run([sys.executable, "-c", child], env=env, capture_output=True, timeout=40)
    assert result.returncode == 77, result.stderr.decode(errors="replace")[-2000:]
    assert AuditDelivery.objects.filter(event_id=event.event_id).exists()
    assert not Audit.objects.filter(delivery_id=event.event_id).exists()
    assert delivery.consume_batch() == 1
    assert Audit.objects.filter(delivery_id=event.event_id).count() == 1


def test_queue_full_falls_back_to_durable_outbox_without_direct_audit(monkeypatch):
    """内存队列写满时回退到持久化 outbox，不直接写审计表。"""
    from queue import Full
    runtime = delivery.AuditDeliveryRuntime()
    monkeypatch.setattr(runtime.queue, "put_nowait", lambda _: (_ for _ in ()).throw(Full()))
    event = _event()
    runtime.submit(delivery.envelope(event))
    assert AuditDelivery.objects.filter(event_id=event.event_id).exists()
    assert not Audit.objects.filter(delivery_id=event.event_id).exists()


def test_acceptance_failure_does_not_ack_and_can_recover(monkeypatch):
    """受理失败时不确认投递，恢复后可重新提交并成功落库。"""
    release = threading.Event()
    actual_persist = delivery.persist
    monkeypatch.setattr(delivery, "consume_batch", lambda *a, **kw: (release.wait(5), 0)[1])
    runtime = delivery.AuditDeliveryRuntime()
    runtime.start()
    event = _event()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(delivery, "persist", lambda rows: (_ for _ in ()).throw(DatabaseError("private storage failure")))
            with pytest.raises(delivery.AuditDeliveryUnavailable, match="audit durable acceptance failed"):
                runtime.submit(delivery.envelope(event))
        assert not AuditDelivery.objects.filter(event_id=event.event_id).exists()
        assert not Audit.objects.filter(delivery_id=event.event_id).exists()
        runtime.submit(delivery.envelope(event))
        assert AuditDelivery.objects.filter(event_id=event.event_id).exists()
    finally:
        release.set()
        runtime.stop()


def test_poison_row_is_retained_and_other_delivery_can_progress():
    """毒行（超长字段）被隔离并退避重试，不阻塞其他正常投递。"""
    poison = _event("poison")
    valid = _event("healthy")
    row = delivery.envelope(poison)
    row.record["action_id"] = "X" * 200  # emulate corruption from before envelope validation
    delivery.persist([row, delivery.envelope(valid)])
    with pytest.raises(DatabaseError):
        delivery.consume_batch()
    delivery.isolate_invalid_delivery()
    poisoned = AuditDelivery.objects.get(event_id=poison.event_id)
    assert poisoned.attempts == 1
    assert poisoned.next_attempt_at > timezone.now()
    assert delivery.consume_batch() == 1
    assert Audit.objects.filter(delivery_id=valid.event_id).count() == 1
    assert AuditDelivery.objects.filter(event_id=poison.event_id).exists()


def test_two_consumers_lock_disjoint_rows_and_commit_once(monkeypatch):
    """两个消费者锁定互不相交的行集并各提交一次，无重复物化。"""
    events = [_event() for _ in range(64)]
    delivery.persist([delivery.envelope(event) for event in events])
    barrier = threading.Barrier(2)
    actual_materialize = delivery._materialize_locked
    locked = []

    def rendezvous(rows):
        """物化会合点：记录锁定行集，屏障等待另一消费者后执行真实物化。"""
        locked.append({row.event_id for row in rows})
        barrier.wait(10)
        return actual_materialize(rows)

    monkeypatch.setattr(delivery, "_materialize_locked", rendezvous)

    def consume():
        """消费者线程：执行批量消费，结束后关闭连接避免泄漏。"""
        from django.db import connections
        try:
            return delivery.consume_batch(limit=32)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: consume(), range(2)))
    assert results == [32, 32]
    assert len(locked) == 2 and not locked[0] & locked[1]
    assert Audit.objects.filter(delivery_id__in=[event.event_id for event in events]).count() == 64
    assert AuditDelivery.objects.count() == 0


def test_publisher_uses_running_writer_and_restart_drains_pending(monkeypatch):
    """发布器使用运行中的写线程；进程重启后待投递事件仍被排空物化。"""
    release = threading.Event()
    actual_consume = delivery.consume_batch

    def hold(*args, **kwargs):
        """占住消费：等待放行后再执行真实消费。"""
        assert release.wait(15)
        return actual_consume(*args, **kwargs)

    with override_settings(TENON_AUDIT_DURABLE_DELIVERY=True):
        monkeypatch.setattr(delivery, "consume_batch", hold)
        delivery.start_if_enabled()
        try:
            AuditPublisher.write(action_id="delivery.writer", actor=None, payload={"read": True})
            assert AuditDelivery.objects.filter(record__action_id="delivery.writer").exists()
            assert not Audit.objects.filter(action_id="delivery.writer").exists()
        finally:
            release.set()
            delivery.stop_if_running()
        # A queued event accepted before any service reaches lifespan survives
        # process restarts and is drained even without further audit calls.
        AuditPublisher.write(action_id="delivery.before_lifespan", actor=None)
        assert AuditDelivery.objects.filter(record__action_id="delivery.before_lifespan").exists()
        monkeypatch.setattr(delivery, "consume_batch", actual_consume)
        delivery.start_if_enabled()
        try:
            deadline = time.monotonic() + 5
            while not Audit.objects.filter(action_id="delivery.before_lifespan").exists() and time.monotonic() < deadline:
                time.sleep(0.05)
            assert Audit.objects.filter(action_id="delivery.before_lifespan").count() == 1
        finally:
            delivery.stop_if_running()


def test_drain_command_reports_backlog_without_removing_unconfirmed(monkeypatch):
    """drain 命令报告积压但不删除未确认投递；到期后才排空。"""
    from io import StringIO
    from django.core.management import call_command, CommandError
    event = _event()
    row = delivery.envelope(event)
    row.next_attempt_at = timezone.now() + timedelta(minutes=2)
    delivery.persist([row])
    output = StringIO()
    call_command("audit_delivery", stdout=output)
    assert "pending=1" in output.getvalue()
    with pytest.raises(CommandError, match="Undelivered"):
        call_command("audit_delivery", "--drain", stdout=output)
    assert AuditDelivery.objects.filter(event_id=event.event_id).exists()
    AuditDelivery.objects.filter(event_id=event.event_id).update(next_attempt_at=timezone.now())
    call_command("audit_delivery", "--drain", stdout=output)
    assert "pending=0" in output.getvalue()
    assert Audit.objects.filter(delivery_id=event.event_id).count() == 1


def test_malformed_audit_is_not_acknowledged():
    """格式非法（超长 action_id）的审计不确认投递，抛出长度校验错误。"""
    event = _event("X" * 200)
    with pytest.raises(ValueError, match="declared length"):
        delivery.deliver(event)
    assert not AuditDelivery.objects.filter(event_id=event.event_id).exists()


def test_transaction_cannot_commit_business_change_if_acceptance_fails_even_when_caught(monkeypatch):
    """即使捕获了审计受理异常，业务变更仍随事务回滚，不得提交。"""
    # An intentionally swallowed audit exception must still roll back the
    # surrounding transaction (use a direct audit row as a harmless DB marker).
    event = _event()
    with transaction.atomic():
        Audit.objects.create(action_id="business-marker", content="test-only")
        with monkeypatch.context() as patch:
            patch.setattr(delivery, "persist", lambda rows: (_ for _ in ()).throw(DatabaseError("no receipt")))
            try:
                delivery.deliver(event)
            except DatabaseError:
                pass
    assert not Audit.objects.filter(action_id="business-marker").exists()
    assert not AuditDelivery.objects.filter(event_id=event.event_id).exists()


def test_actual_pg_backend_disconnect_before_receipt_never_acks_and_reconnects(monkeypatch):
    """真实终止 PG 后端连接（INSERT 后 COMMIT 前）时不确认投递，重连后可恢复。"""
    # Deliberately terminate only the dedicated writer's PG session in the
    # isolated localhost test DB, after its real INSERT but before COMMIT.
    assert connection.settings_dict["HOST"] in {"127.0.0.1", "localhost"}
    assert "test" in str(connection.settings_dict["NAME"])
    inserted = threading.Event()
    killed = threading.Event()
    release_consumer = threading.Event()
    session_pid = []
    original_bulk_create = AuditDelivery.objects.bulk_create

    def interrupted_insert(*args, **kwargs):
        """中断插入：真实批量插入后记录后端 PID，等待连接被终止再返回。"""
        rows = original_bulk_create(*args, **kwargs)
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_backend_pid()")
            session_pid.append(cursor.fetchone()[0])
        inserted.set()
        assert killed.wait(10)
        return rows

    monkeypatch.setattr(delivery, "consume_batch", lambda *a, **kw: (release_consumer.wait(5), 0)[1])
    runtime = delivery.AuditDeliveryRuntime()
    runtime.start()
    event = _event()
    try:
        with monkeypatch.context() as patch:
            patch.setattr(AuditDelivery.objects, "bulk_create", interrupted_insert)
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(runtime.submit, delivery.envelope(event))
                try:
                    assert inserted.wait(10)
                    with connection.cursor() as cursor:
                        cursor.execute("SELECT pg_terminate_backend(%s)", [session_pid[0]])
                        assert cursor.fetchone()[0] is True
                finally:
                    killed.set()
                with pytest.raises(delivery.AuditDeliveryUnavailable, match="audit durable acceptance failed"):
                    future.result(timeout=10)
        assert not AuditDelivery.objects.filter(event_id=event.event_id).exists()
        assert not Audit.objects.filter(delivery_id=event.event_id).exists()
        runtime.submit(delivery.envelope(event))
        assert AuditDelivery.objects.filter(event_id=event.event_id).count() == 1
    finally:
        killed.set()
        release_consumer.set()
        runtime.stop()


def test_nontransactional_writer_does_not_open_caller_connections():
    """未持有业务连接的并发事件仅占专用写线程会话，不额外占用调用方数据库连接。"""
    from django.db import connections

    count = 100
    events = [_event("connection-budget") for _ in range(count)]
    barrier = threading.Barrier(count)

    def publish(event):
        assert connection.connection is None
        try:
            barrier.wait(15)
            delivery.deliver(event)
            assert connection.connection is None
        finally:
            connections.close_all()

    with override_settings(TENON_AUDIT_DURABLE_DELIVERY=True):
        delivery.start_if_enabled()
        try:
            with ThreadPoolExecutor(max_workers=count) as pool:
                list(pool.map(publish, events))
            ids = [event.event_id for event in events]
            deadline = time.monotonic() + 10
            while Audit.objects.filter(delivery_id__in=ids).count() != count and time.monotonic() < deadline:
                time.sleep(0.05)
            assert Audit.objects.filter(delivery_id__in=ids).count() == count
            assert not AuditDelivery.objects.filter(event_id__in=ids).exists()
        finally:
            delivery.stop_if_running()


def test_disable_keeps_history_and_pending_until_explicit_drain():
    """关闭异步模式恢复同步写入，不丢历史审计或已受理待投递事件。"""
    from io import StringIO
    from django.core.management import call_command

    with override_settings(TENON_AUDIT_DURABLE_DELIVERY=False):
        AuditPublisher.write(action_id="delivery.history", actor=None, payload={"old": True})
    historical = Audit.objects.get(action_id="delivery.history")
    assert historical.delivery_id is None

    with override_settings(TENON_AUDIT_DURABLE_DELIVERY=True):
        with transaction.atomic():
            AuditPublisher.write(action_id="delivery.pending", actor=None, payload={"new": True})
    pending = AuditDelivery.objects.get(record__action_id="delivery.pending")

    with override_settings(TENON_AUDIT_DURABLE_DELIVERY=False):
        AuditPublisher.write(action_id="delivery.after_disable", actor=None)
        assert Audit.objects.filter(action_id="delivery.after_disable", delivery_id__isnull=True).exists()
        assert AuditDelivery.objects.filter(event_id=pending.event_id).exists()
        output = StringIO()
        call_command("audit_delivery", "--drain", stdout=output)
        assert "pending=0" in output.getvalue()

    assert Audit.objects.get(pk=historical.pk).extension.payload == {"old": True}
    assert Audit.objects.get(delivery_id=pending.event_id).extension.payload == {"new": True}
    assert not AuditDelivery.objects.filter(event_id=pending.event_id).exists()
