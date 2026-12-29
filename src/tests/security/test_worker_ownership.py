"""Worker 任务所有权与安全边界测试：过期租约、幂等回执、失败结算与数据库会话隔离。"""

import threading
from uuid import uuid4
from unittest.mock import patch

import pytest
from django.core.cache import cache
from django.db import connections

from src.apps.workers.keys import worker_claimed_queue_key, worker_idempotency_key
from src.apps.workers.runner import WorkerRunner
from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable, _redis
from src.plugin_sdk.errors import PluginError


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("fail", [False, True])
def test_expired_execution_cannot_overlap_or_publish(monkeypatch, fail):
    """租约过期后旧执行不得与新执行重叠，其结果也不得覆盖已验证的回执。"""
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    queue = "default"
    name = "example." + uuid4().hex
    task_id = TaskQueue.enqueue(queue, name, {})
    first = TaskQueue.claim(queue, timeout=1)
    started, release = threading.Event(), threading.Event()
    effects, errors = [], []

    def old(payload):
        """旧执行：阻塞等待放行后写入效果，按参数模拟失败或成功。"""
        started.set()
        assert release.wait(8)
        effects.append("old")
        if fail:
            raise PluginError("stale failure", retryable=False)
        return {"writer": "old"}

    def consume():
        """消费线程：处理首个投递并捕获队列丢失异常。"""
        try:
            WorkerRunner(queue, {name: old})._process_delivery(first)
        except WorkerQueueUnavailable:
            errors.append("lost")
        finally:
            connections.close_all()

    with patch("src.apps.workers.dead_letter.DeadLetterQueue.push") as dead:
        thread = threading.Thread(target=consume)
        thread.start()
        try:
            assert started.wait(5)
            cache.delete(worker_idempotency_key(task_id))
            _redis().zadd(worker_claimed_queue_key(queue), {first.lease: 1}, xx=True)
            second = TaskQueue.claim(queue, timeout=1)
            assert second.task["task_id"] == task_id
            assert not TaskQueue.renew(first)
            WorkerRunner(queue, {name: lambda _: effects.append("new")})._process_delivery(second)
            assert effects == []
            TaskQueue.set_result(task_id, {"status": "ok", "result": {"writer": "verified"}})
        finally:
            release.set()
            thread.join(10)
        assert errors == ["lost"]
        assert effects == ["old"]
        assert TaskQueue.get_result(task_id)["result"] == {"writer": "verified"}
        dead.assert_not_called()


@pytest.mark.django_db(transaction=True)
def test_success_survives_loss_of_redis_keys(monkeypatch):
    """成功回执的 Redis 键被删除后，重复执行仍被幂等锁拦截。"""
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    name, key = "example." + uuid4().hex, uuid4().hex
    effects = []
    runner = WorkerRunner("default", {name: lambda _: effects.append("once")})
    for _ in range(2):
        TaskQueue.enqueue("default", name, {}, idempotency_key=key)
        runner._process_delivery(TaskQueue.claim("default", timeout=1))
        import hashlib
        from src.apps.workers.keys import worker_result_key
        lock = worker_idempotency_key(key)
        cache.delete_many([lock, worker_result_key("completed:" + hashlib.sha256(lock.encode()).hexdigest())])
    assert effects == ["once"]


@pytest.mark.django_db(transaction=True)
def test_plugin_execution_and_lifecycle_exclude_each_other():
    """插件暂停与在途执行互斥：任一方活跃时另一方无法进入。"""
    from src.apps.plugin.models import Plugin
    from src.apps.workers.execution import Execution, ExecutionBusy, pause_plugin_workers
    Plugin.objects.create(name="demo", version="1", directory_name="demo", status="enabled")
    execution = Execution(uuid4().hex, str(uuid4()), uuid4().hex, "demo")
    with pause_plugin_workers("demo"):
        with pytest.raises(ExecutionBusy):
            execution.reserve()
    assert execution.reserve()
    with pytest.raises(RuntimeError, match="任务执行中"):
        with pause_plugin_workers("demo"):
            pytest.fail("running task lost its plugin")
    execution.finish()
    with pause_plugin_workers("demo"):
        assert not execution.owned().exists()


def test_expired_unclaimed_delivery_cannot_renew_or_publish(monkeypatch):
    """过期未确认的投递不得续租、发布结果、入队或进入死信。"""
    from src.apps.workers.dead_letter import DeadLetterQueue
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    queue, name = "default", "test.lease"
    task_id = TaskQueue.enqueue(queue, name, {})
    delivery = TaskQueue.claim(queue, timeout=1)
    _redis().zadd(worker_claimed_queue_key(queue), {delivery.lease: 1}, xx=True)
    assert not TaskQueue.renew(delivery)
    with pytest.raises(WorkerQueueUnavailable):
        TaskQueue.set_result(task_id, {"status": "error"}, delivery=delivery)
    with pytest.raises(WorkerQueueUnavailable):
        TaskQueue.enqueue(queue, name, {}, delivery=delivery)
    with pytest.raises(WorkerQueueUnavailable):
        DeadLetterQueue.push(task_id, queue, name, {}, "expired", delivery=delivery)
    assert DeadLetterQueue.get(task_id) is None
    assert TaskQueue.get_result(task_id) is None


@pytest.mark.django_db(transaction=True)
def test_running_sandbox_timeout_does_not_replay(monkeypatch):
    """沙箱执行超时（未确认失败）保留在途执行记录且不重放任务。"""
    from src.apps.plugin.core.sandbox import PluginExecutionUnconfirmed
    from src.apps.workers.models import WorkerExecution
    from src.apps.workers.dead_letter import DeadLetterQueue
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    calls = []

    def handler(payload):
        """任务处理函数：记录调用并抛出未确认的超时异常。"""
        calls.append(1)
        raise PluginExecutionUnconfirmed("demo", "timeout", "TimeoutError")

    task_id = TaskQueue.enqueue("default", "demo.timeout", {})
    runner = WorkerRunner("default", {"demo.timeout": handler})
    runner._process_delivery(TaskQueue.claim("default", timeout=1))
    assert WorkerExecution.objects.filter(task_id=task_id, completed_at=None).exists()
    assert DeadLetterQueue.get(task_id) is None
    assert calls == [1]


@pytest.mark.django_db
def test_drain_check_refuses_queued_claimed_and_delayed(monkeypatch):
    """队列清空检查在存在排队、已认领或延迟任务时必须拒绝。"""
    from django.core.management import call_command
    from django.core.management.base import CommandError
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    args = ["worker_execution", "--check-drained", "--queue", "other"]
    call_command(*args)
    TaskQueue.enqueue("plugin-cleanup", "demo.cleanup", {})
    with pytest.raises(CommandError):
        call_command(*args)
    claimed = TaskQueue.claim("plugin-cleanup", timeout=1)
    with pytest.raises(CommandError):
        call_command(*args)
    TaskQueue.acknowledge(claimed)
    call_command(*args)
    TaskQueue.enqueue("other", "demo.task", {}, delay_seconds=60)
    with pytest.raises(CommandError):
        call_command(*args)


@pytest.mark.django_db
@pytest.mark.parametrize("outcome", ["not-applied", "completed"])
def test_resolution_requires_exact_owner_and_stopped_process(outcome):
    """执行记录核对必须精确匹配任务与持有者，且确认原进程已停止。"""
    from django.core.management import call_command
    from django.core.management.base import CommandError
    from src.apps.workers.models import WorkerExecution
    row = WorkerExecution.objects.create(fingerprint=uuid4().hex, task_id=uuid4(), owner=uuid4())
    args = ["worker_execution", "--task-id", str(row.task_id), "--outcome", outcome]
    with pytest.raises(CommandError):
        call_command(*args, "--owner", str(row.owner))
    with pytest.raises(CommandError):
        call_command(*args, "--owner", str(uuid4()), "--confirm-stopped")
    assert WorkerExecution.objects.filter(pk=row.pk, completed_at=None).exists()
    call_command(*args, "--owner", str(row.owner), "--confirm-stopped")
    assert WorkerExecution.objects.filter(pk=row.pk, completed_at__isnull=False).exists() == (outcome == "completed")
    assert not WorkerExecution.objects.filter(pk=row.pk, completed_at=None).exists()
    with pytest.raises(CommandError):
        call_command(*args, "--owner", str(row.owner), "--confirm-stopped")


@pytest.mark.django_db(transaction=True)
def test_result_publish_interruption_restores_completed_scope(monkeypatch):
    """结果发布中途断连后，恢复执行不得重复副作用并补写降级回执。"""
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    queue, name = "default", "test.completion"
    task_id = TaskQueue.enqueue(queue, name, {})
    scope = {"owner": 91}
    TaskQueue.set_result(task_id, {"status": "pending", "scope": scope})
    calls = []
    runner = WorkerRunner(queue, {name: lambda _: calls.append(1)})
    first = TaskQueue.claim(queue, timeout=1)
    publish = TaskQueue.set_result

    def interrupt(key, result, **kwargs):
        """模拟 set_result：成功状态写入时抛连接错误制造中断。"""
        if result["status"] == "ok":
            raise ConnectionError
        publish(key, result, **kwargs)

    with patch.object(TaskQueue, "set_result", side_effect=interrupt):
        with pytest.raises(ConnectionError):
            runner._process_delivery(first)
    cache.delete(worker_idempotency_key(task_id))
    _redis().zadd(worker_claimed_queue_key(queue), {first.lease: 1}, xx=True)
    runner._process_delivery(TaskQueue.claim(queue, timeout=1))
    assert calls == [1]
    assert TaskQueue.get_result(task_id) == {"status": "ok", "scope": scope, "result_unavailable": True}


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("lose_receipt", [True, False])
def test_same_task_with_live_completed_lock_restores_terminal_status(monkeypatch, lose_receipt):
    """幂等锁存活时同一任务重复执行不重放，终态回执可恢复。"""
    import hashlib
    from src.apps.workers.keys import worker_result_key
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    effects = []
    task_id = str(uuid4())
    runner = WorkerRunner("default", {"demo.run": lambda _: effects.append("once")})
    for n in range(2):
        TaskQueue.enqueue("default", "demo.run", {}, task_id=task_id)
        runner._process_delivery(TaskQueue.claim("default", timeout=1))
        if not n:
            TaskQueue.delete_result(task_id)
            lock = worker_idempotency_key(task_id)
            assert cache.get(lock) == 1
            if lose_receipt:
                cache.delete(worker_result_key("completed:" + hashlib.sha256(lock.encode()).hexdigest()))
    assert TaskQueue.get_result(task_id) == {"status": "ok", "result_unavailable": True}
    assert effects == ["once"]


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("retry", [False, True])
def test_disposition_consumes_original_claim_before_ack(monkeypatch, retry):
    """失败处置在确认前先消耗原租约，再按可重试性入延迟队列或死信。"""
    from src.apps.workers.dead_letter import DeadLetterQueue
    from src.apps.workers.keys import worker_delayed_queue_key
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    queue, name = "default", "test.failure"
    task_id = TaskQueue.enqueue(queue, name, {}, coalesce_key="one")
    first = TaskQueue.claim(queue, timeout=1)

    def handler(payload):
        """任务处理函数：按参数抛出可重试或不可重试的插件错误。"""
        raise PluginError("unavailable", retryable=retry, retry_after=30)

    with patch("src.apps.workers.retry.time.sleep"), patch.object(TaskQueue, "acknowledge"):
        WorkerRunner(queue, {name: handler})._process_delivery(first)
    assert _redis().zcard(worker_claimed_queue_key(queue)) == 0
    assert _redis().zcard(worker_delayed_queue_key(queue)) == int(retry)
    assert bool(DeadLetterQueue.get(task_id)) != retry
    assert TaskQueue.claim(queue, timeout=0) is None
    if not retry:
        assert not DeadLetterQueue.ack(task_id, delivery=first)
        assert DeadLetterQueue.get(task_id)


@pytest.mark.django_db(transaction=True)
def test_unconfirmed_failure_callback_retains_execution(monkeypatch):
    """终态失败回调自身未确认时，在途执行记录必须保留。"""
    from src.apps.plugin.core.sandbox import PluginExecutionUnconfirmed
    from src.apps.workers.models import WorkerExecution
    from src.apps.workers.dead_letter import DeadLetterQueue
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    name = "demo.callback"

    def handler(payload):
        """任务处理函数：直接抛出普通插件错误。"""
        raise PluginError("failed")

    def callback(payload, failure):
        """终态失败回调：抛出未确认超时模拟回调侧失败。"""
        raise PluginExecutionUnconfirmed("demo", "timeout")

    task_id = TaskQueue.enqueue("default", name, {})
    runner = WorkerRunner("default", {name: handler})
    with patch.object(runner, "_resolve_terminal_failure_handler", return_value=callback):
        runner._process_delivery(TaskQueue.claim("default", timeout=1))
    assert WorkerExecution.objects.filter(task_id=task_id, completed_at=None).exists()
    assert DeadLetterQueue.get(task_id) is None


@pytest.mark.django_db(transaction=True)
def test_unclassified_handler_failure_does_not_repeat_side_effect(monkeypatch):
    """未分类的 handler 失败不重放已发生的副作用，仅标记延迟确认。"""
    from src.apps.workers.dead_letter import DeadLetterQueue

    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    effects = []

    def handler(payload):
        """任务处理函数：先写入副作用再抛提交后异常。"""
        effects.append("applied")
        raise RuntimeError("notification failed after commit")

    name = "owner-check.after-commit"
    task_id = TaskQueue.enqueue("default", name, {})
    first = TaskQueue.claim("default", timeout=1)
    with patch("src.apps.workers.retry.time.sleep"):
        WorkerRunner("default", {name: handler})._process_delivery(first)
    from django.core.management import call_command
    from src.apps.workers.models import WorkerExecution

    row = WorkerExecution.objects.get(task_id=task_id, completed_at=None)
    assert effects == ["applied"]
    assert TaskQueue.get_result(task_id) == {"status": "deferred", "reason": "execution_unconfirmed"}
    assert DeadLetterQueue.get(task_id) is None
    assert _redis().zcard(worker_claimed_queue_key("default")) == 1
    call_command("worker_execution", "--task-id", task_id, "--owner", str(row.owner),
                 "--outcome", "completed", "--confirm-stopped")
    _redis().zadd(worker_claimed_queue_key("default"), {first.lease: 1}, xx=True)
    WorkerRunner("default", {name: handler})._process_delivery(TaskQueue.claim("default", timeout=1))
    assert effects == ["applied"]
    assert TaskQueue.get_result(task_id) == {"status": "ok", "result_unavailable": True}


@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("phase", ["handler", "callback", "teardown", "rate_limit"])
def test_registered_plugin_worker_preserves_failure_class(monkeypatch, phase):
    """注册型插件 Worker 在 handler/回调/清理/限流各阶段保留失败分类。"""
    from types import SimpleNamespace
    from src.apps.plugin.core.worker_port import PluginWorkerPortAdapter
    from src.apps.plugin.models import Plugin
    from src.apps.workers.dead_letter import DeadLetterQueue
    from src.apps.workers.models import WorkerExecution
    from src.plugin_sdk.errors import PluginRateLimitError

    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    plugin_id = "receipt-plugin"
    plugin = SimpleNamespace(plugin_id=plugin_id, _bound_sdk_context=lambda: None)
    ctx = SimpleNamespace(plugin_id=plugin_id, plugin_dir=None, sandbox_disabled=False, permissions=[],
                          has_permission=lambda permission: permission == "worker.handler")
    Plugin.objects.create(name=plugin_id, directory_name=plugin_id, status="enabled", version="1")
    port = PluginWorkerPortAdapter(plugin, ctx)
    name = "receipt_plugin.work"
    effects, attempts = [], []

    def handler(payload):
        """任务处理函数：按阶段模拟声明失败、限流或写入后异常。"""
        attempts.append(1)
        if phase == "callback":
            raise PluginError("declared failure")
        if phase == "rate_limit" and len(attempts) == 1:
            raise PluginRateLimitError(retry_after=0)
        effects.append("write")
        if phase == "handler":
            raise RuntimeError("after write")
        return {"ok": True}

    def callback(payload, failure):
        """终态失败回调：清理后抛异常模拟回调侧失败。"""
        effects.append("cleanup")
        raise RuntimeError("after cleanup")

    if phase == "teardown":
        from src.apps.plugin.core import sandbox
        close_connections = sandbox._close_worker_connections

        def finish_connections():
            """替换连接收尾：handler 返回后抛连接错误模拟清理失败。"""
            close_connections()
            if effects:
                raise ConnectionError("database cleanup failed after handler returned")

        monkeypatch.setattr(sandbox, "_close_worker_connections", finish_connections)
    port.register_handler(name, handler)
    try:
        if phase == "callback":
            port.register_terminal_failure_handler(name, callback)
        jid = TaskQueue.enqueue("default", name, {}, producer_plugin_id=plugin_id)
        runner = WorkerRunner("default", {})
        first = TaskQueue.claim("default", timeout=1)
        runner._process_delivery(first)
        if phase == "rate_limit":
            assert len(attempts) == 2 and effects == ["write"]
            assert TaskQueue.get_result(jid)["result"] == {"ok": True}
        else:
            assert WorkerExecution.objects.filter(task_id=jid, completed_at=None).exists()
            assert DeadLetterQueue.get(jid) is None
            assert TaskQueue.get_result(jid) == {"status": "deferred", "reason": "execution_unconfirmed"}
            _redis().zadd(worker_claimed_queue_key("default"), {first.lease: 1}, xx=True)
            runner._process_delivery(TaskQueue.claim("default", timeout=1))
            assert len(attempts) == 1 and effects == (["cleanup"] if phase == "callback" else ["write"])
    finally:
        port.unregister_handler(name)


@pytest.mark.django_db(transaction=True)
def test_pending_execution_protects_missing_handler_and_preexisting_replay(monkeypatch):
    """在途执行保护缺失 handler 的任务与死信重放，防止重复副作用。"""
    from src.apps.workers.dead_letter import DeadLetterQueue
    from src.apps.workers.execution import Execution, ExecutionBusy
    from src.apps.workers.keys import worker_delayed_queue_key

    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    task_id, name = str(uuid4()), "missing-plugin.work"
    execution = Execution(worker_idempotency_key(task_id), task_id, uuid4().hex, "")
    assert execution.reserve()
    TaskQueue.enqueue("default", name, {}, task_id=task_id)
    original = TaskQueue.claim("default", timeout=1)
    WorkerRunner("default", {})._process_delivery(original)
    assert TaskQueue.get_result(task_id) is None
    assert _redis().zcard(worker_delayed_queue_key("default")) == 1

    DeadLetterQueue.push(task_id, "default", name, {}, "legacy dead letter")
    with pytest.raises(ExecutionBusy):
        DeadLetterQueue.retry(task_id)
    effects = []
    replay = TaskQueue.enqueue("other", name, {}, source_dlq_task_id=task_id, idempotency_key=f"dlq-replay:{task_id}")
    runner = WorkerRunner("other", {name: lambda _: effects.append(1)})
    first = TaskQueue.claim("other", timeout=1)
    runner._process_delivery(first)
    assert TaskQueue.get_result(replay) is None and effects == []

    execution.finish()
    with pytest.raises(ExecutionBusy):
        DeadLetterQueue.retry(task_id)
    delayed = worker_delayed_queue_key("other")
    [(encoded, _)] = _redis().zrange(delayed, 0, -1, withscores=True)
    _redis().zadd(delayed, {encoded: 1}, xx=True)
    runner._process_delivery(TaskQueue.claim("other", timeout=1))
    assert effects == [] and TaskQueue.get_result(replay)["reason"] == "original_task_completed"
    assert DeadLetterQueue.get(task_id) is None
    delayed = worker_delayed_queue_key("default")
    [(encoded, _)] = _redis().zrange(delayed, 0, -1, withscores=True)
    _redis().zadd(delayed, {encoded: 1}, xx=True)
    WorkerRunner("default", {})._process_delivery(TaskQueue.claim("default", timeout=1))
    assert TaskQueue.get_result(task_id) == {"status": "ok", "result_unavailable": True}


@pytest.mark.django_db(transaction=True)
def test_uncertain_coalesced_task_backs_off_without_new_work_or_log_storm(monkeypatch):
    """不确定的合并任务按退避重排，不产生新工作与日志风暴。"""
    import json
    from src.apps.workers.execution import Execution
    from src.apps.workers.keys import worker_delayed_queue_key

    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    task_id, name, payload = str(uuid4()), "periodic.work", {"sample": 42}
    original = Execution(worker_idempotency_key(task_id), task_id, uuid4().hex, "")
    assert original.reserve()
    assert TaskQueue.enqueue("default", name, payload, task_id=task_id, coalesce_key="project") == task_id
    effects = []
    runner = WorkerRunner("default", {name: lambda value: effects.append(value)})
    redis, delayed = _redis(), worker_delayed_queue_key("default")
    with patch("src.apps.workers.task_queue.Log.warning") as warning:
        for wait in (120, 240, 480, 900, 900):
            delivery = TaskQueue.claim("default", timeout=1)
            runner._process_delivery(delivery)
            [(encoded, deadline)] = redis.zrange(delayed, 0, -1, withscores=True)
            sec, usec = redis.time()
            assert wait - 2 < deadline - (sec + usec / 1e6) <= wait
            assert json.loads(encoded)["payload"] == payload
            assert redis.zcard(worker_claimed_queue_key("default")) == 0
            assert TaskQueue.claim("default", timeout=0) is None
            assert TaskQueue.enqueue("default", name, {"sample": 99}, coalesce_key="project") == task_id
            with pytest.raises(WorkerQueueUnavailable):
                TaskQueue.park_unconfirmed(delivery, task_id)
            assert redis.zcard(delayed) == 1 and effects == []
            redis.zadd(delayed, {encoded: 1}, xx=True)
        assert len([c for c in warning.call_args_list if "等待原执行" in str(c.args[0])]) == 1
    original.release()
    runner._process_delivery(TaskQueue.claim("default", timeout=1))
    assert effects == [payload]
    assert TaskQueue.get_result(task_id)["status"] == "ok"


@pytest.mark.parametrize("changed", ["lock", "lease", "newer_reservation", "none"])
def test_success_settlement_all_or_nothing(monkeypatch, changed):
    """成功结算要么全部落账要么全部不变（租约/锁/预留任一变化即拒绝）。"""
    from src.apps.workers.keys import worker_result_key
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    queue, task_type = "default", "atomic-success"
    task_id = TaskQueue.enqueue(queue, task_type, {}, coalesce_key="job")
    delivery = TaskQueue.claim(queue, timeout=1)
    lock = WorkerRunner._acquire_idempotency_lock(task_id, task_id)
    receipt = worker_result_key("test-receipt:" + task_id)
    reservation, token = TaskQueue.reservation(delivery)
    result = {"status": "ok", "scope": {"project_id": "sample"}}
    red = _redis()
    with pytest.raises(ValueError, match="当前非死信"):
        TaskQueue.set_result(str(uuid4()), result, delivery=delivery, lock=lock, receipt_key=receipt, settle=True)
    with pytest.raises(ValueError, match="当前非死信"):
        TaskQueue.set_result(task_id, {"status": "error"}, delivery=delivery, lock=lock, receipt_key=receipt, settle=True)
    if changed == "lease":
        red.zadd(worker_claimed_queue_key(queue), {delivery.lease: 1}, xx=True)
    elif changed == "lock":
        cache.set(lock[0], "newer-lease")
    elif changed == "newer_reservation":
        red.set(reservation, "newer-token")
    def publish():
        """以当前租约/锁/预留状态尝试结算成功结果。"""
        return TaskQueue.set_result(task_id, result, delivery=delivery, lock=lock, receipt_key=receipt, settle=True)
    if changed in ("lease", "lock"):
        with pytest.raises(WorkerQueueUnavailable):
            publish()
        assert cache.get(receipt) is None and TaskQueue.get_result(task_id) is None
        assert red.zscore(worker_claimed_queue_key(queue), delivery.lease) is not None
        assert red.get(reservation) in (token, token.encode())
        assert cache.get(lock[0]) == ("newer-lease" if changed == "lock" else lock[1])
    else:
        assert publish() is True
        assert cache.get(receipt) == task_id and TaskQueue.get_result(task_id) == result
        assert cache.get(lock[0]) == 1 and red.zscore(worker_claimed_queue_key(queue), delivery.lease) is None
        assert red.get(reservation) in (("newer-token", b"newer-token") if changed == "newer_reservation" else (None,))


@pytest.mark.django_db(transaction=True)
def test_receipt_session_closes_and_recovers_without_reconnecting_business():
    """回执专用数据库会话关闭后可恢复，且业务连接不受影响。"""
    from django.db import DatabaseError, transaction
    from src.apps.workers.execution import Execution, receipt_alias, worker_database_session

    business = connections["default"]
    age = business.settings_dict["CONN_MAX_AGE"]
    with worker_database_session():
        alias = receipt_alias()
        if business.vendor != "postgresql":
            assert alias == "default"
            return
        assert alias != "default"
        receipts = connections[alias]
        with business.cursor() as cursor:
            cursor.execute("SELECT pg_backend_pid()")
            original_pid = cursor.fetchone()[0]
            with receipts.cursor() as rc:
                rc.execute("SELECT pg_backend_pid()")
                broken_pid = rc.fetchone()[0]
            assert original_pid != broken_pid
            cursor.execute("SELECT pg_terminate_backend(%s)", [broken_pid])
            assert cursor.fetchone()[0]
            first = Execution(uuid4().hex, str(uuid4()), uuid4().hex, "")
            with pytest.raises(DatabaseError):
                first.reserve()
            assert first.reserve()
            first.finish()
            with receipts.cursor() as rc:
                rc.execute("SELECT pg_backend_pid()")
                assert rc.fetchone()[0] not in (original_pid, broken_pid)
            cursor.execute("SELECT pg_backend_pid()")
            assert original_pid == cursor.fetchone()[0]
    assert receipt_alias() == "default" and receipts.connection is None
    assert business.settings_dict["CONN_MAX_AGE"] == age
    with transaction.atomic(), worker_database_session():
        assert receipt_alias() == "default"


@pytest.mark.django_db(transaction=True)
def test_commit_response_lost_after_atomic_success_does_not_repeat(monkeypatch):
    """原子成功后的确认回执丢失不导致任务重复执行。"""
    from src.apps.workers.task_queue import _SETTLE_SUCCESS
    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", uuid4().hex)
    queue, name = "default", "network-lost-after-ack"
    red = _redis()
    normal = red.eval
    task_id = TaskQueue.enqueue(queue, name, {})
    writes = []
    runner = WorkerRunner(queue, {name: lambda _: writes.append(1)})
    def lose_reply(script, *args, **kwargs):
        """模拟 Redis eval：成功结算脚本执行后丢失应答。"""
        result = normal(script, *args, **kwargs)
        if script == _SETTLE_SUCCESS:
            raise ConnectionError("settle reply unavailable")
        return result
    with patch("src.apps.workers.task_queue._redis", return_value=red), patch.object(red, "eval", side_effect=lose_reply), pytest.raises(ConnectionError, match="reply unavailable"):
        runner._process_delivery(TaskQueue.claim(queue, timeout=1))
    assert TaskQueue.get_result(task_id) == {"status": "ok"}
    assert not red.zcard(worker_claimed_queue_key(queue))
    TaskQueue.enqueue(queue, name, {}, task_id=task_id)
    runner._process_delivery(TaskQueue.claim(queue, timeout=1))
    assert writes == [1]


@pytest.mark.django_db(transaction=True)
def test_fork_guard_separates_idle_receipts_and_fences_open_transaction():
    """fork 前关闭空闲回执连接，fork 后隔离打开中的事务连接。"""
    from os import getpid
    from django.db import transaction
    from src.apps.workers.execution import (
        _after_fork_child, _before_fork, _receipt_session, receipt_alias, worker_database_session,
    )

    with worker_database_session():
        alias = receipt_alias()
        if connections["default"].vendor != "postgresql":
            assert alias == "default"
            return
        db = connections[alias]
        db.ensure_connection()
        _before_fork()
        assert db.connection is None
        _receipt_session.pid = -1
        _after_fork_child()
        assert receipt_alias() == alias
        with transaction.atomic(using=alias):
            raw = db.connection
            _before_fork()
            assert raw is db.connection
            _receipt_session.pid = -1
            try:
                _after_fork_child()
                with pytest.raises(WorkerQueueUnavailable, match="不能继承"):
                    receipt_alias()
            finally:
                _receipt_session.pid = getpid()
