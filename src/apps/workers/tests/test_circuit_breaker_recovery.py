from unittest.mock import patch

import pytest

from src.apps.workers.degradation import CircuitBreaker, CircuitState


def test_rejected_calls_do_not_postpone_the_recovery_probe(monkeypatch):
    """验证 OPEN 状态期间记录的失败不会推迟恢复探测时间。

    Args:
        monkeypatch: 用于替换 ``time.time`` 的 pytest fixture。
    """
    now = [100.0]
    monkeypatch.setattr('time.time', lambda: now[0])
    breaker = CircuitBreaker('isolated-handler', failure_threshold=1, recovery_timeout=30)
    breaker.record_failure()
    for tick in range(1, 30):
        now[0] = 100.0 + tick
        assert not breaker.is_available()
        breaker.record_failure()
    now[0] = 131.0
    assert breaker.is_available()
    assert breaker.state == CircuitState.HALF_OPEN
    breaker.record_success()
    assert breaker.state == CircuitState.CLOSED


def test_open_breaker_reports_remaining_recovery_seconds(monkeypatch):
    """验证 OPEN 状态断路器会报告距恢复探测的剩余秒数。

    Args:
        monkeypatch: 用于替换 ``time.time`` 的 pytest fixture。
    """
    now = [100.0]
    monkeypatch.setattr('time.time', lambda: now[0])
    breaker = CircuitBreaker('isolated-remaining', failure_threshold=1, recovery_timeout=30)
    breaker.record_failure()
    now[0] = 110.0
    assert breaker.retry_after_seconds() == 21
    now[0] = 131.0
    assert breaker.retry_after_seconds() == 0


def test_open_breaker_defers_task_by_remaining_recovery_not_dlq():
    """验证 OPEN 断路器按剩余恢复时长延后重派任务而非落入死信队列。

    熔断拒绝是瞬时依赖保护：任务必须按剩余恢复时长重新入队，而不是进入
    ``with_retry`` 原地重试耗尽后积压到死信队列（实测 43 条积压）。
    """
    from src.apps.workers.runner import WorkerRunner
    from src.apps.workers.task_queue import register_handler, unregister_handler

    task_type = 'tests.breaker_open_defer'
    calls: list[dict] = []
    register_handler(task_type, lambda payload: calls.append(payload) or {'ok': True})
    breaker = CircuitBreaker(f'handler:{task_type}', failure_threshold=1, recovery_timeout=25)
    breaker.record_failure()
    from src.apps.workers.degradation import _breakers

    _breakers[f'handler:{task_type}'] = breaker
    unregister = lambda: (_breakers.pop(f'handler:{task_type}', None), unregister_handler(task_type))
    try:
        runner = WorkerRunner('default', {}, poll_timeout=0)
        with patch.object(WorkerRunner, '_acquire_idempotency_lock', return_value=True), \
                patch.object(WorkerRunner, '_release_idempotency_lock'), \
                patch('src.apps.workers.task_queue.TaskQueue.get_result', return_value=None), \
                patch('src.apps.workers.task_queue.TaskQueue.set_result'), \
                patch('src.apps.workers.task_queue.TaskQueue.enqueue') as enqueue, \
                patch('src.apps.workers.dead_letter.DeadLetterQueue.push') as dlq_push:
            runner._process({
                'task_id': 'breaker-open-task',
                'queue': 'default',
                'task_type': task_type,
                'payload': {'project_id': 'p'},
                'idempotency_key': 'breaker-open-task',
            })
        assert calls == []
        dlq_push.assert_not_called()
        enqueue.assert_called_once()
        assert enqueue.call_args.kwargs['delay_seconds'] == breaker.retry_after_seconds()
        assert 1 <= enqueue.call_args.kwargs['delay_seconds'] <= 26
        assert enqueue.call_args.kwargs['retryable_error_attempts'] == 1
    finally:
        unregister()
