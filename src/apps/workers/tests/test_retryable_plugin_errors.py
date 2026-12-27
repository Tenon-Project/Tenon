from unittest.mock import patch

import pytest

from src.apps.workers.retry import RetryPolicy, with_retry
from src.apps.workers.runner import WorkerRunner
from src.plugin_sdk.errors import PluginQuotaError, PluginUnavailableError


def test_retryable_plugin_error_honors_retry_after():
    """验证 ``with_retry`` 会遵守可重试插件异常指定的 ``retry_after`` 延迟。"""
    attempts = 0
    policy = RetryPolicy(max_attempts=3, base_delay_ms=1, jitter=False)

    def operation():
        """前两次抛出 ``PluginUnavailableError``，第三次返回 ``"ok"``。

        Returns:
            第三次尝试时返回 ``"ok"``。

        Raises:
            PluginUnavailableError: 前两次尝试时抛出。
        """
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            raise PluginUnavailableError("accounting is settling", retry_after=5)
        return "ok"

    with patch("src.apps.workers.retry.time.sleep") as sleep:
        result = with_retry(
            operation,
            policy=policy,
            is_retryable=lambda error: not isinstance(error, PluginQuotaError),
            retry_delay_for_error=lambda error: error.retry_after
            if isinstance(error, PluginUnavailableError)
            else None,
        )

    assert result == "ok"
    assert attempts == 3
    assert [call.args[0] for call in sleep.call_args_list] == [5.0, 5.0]


def test_non_retryable_plugin_error_is_not_retried():
    """验证不可重试的插件异常会立即抛出且不发生休眠等待。"""
    attempts = 0

    def operation():
        """无条件抛出 ``PluginQuotaError`` 以模拟不可重试异常。

        Raises:
            PluginQuotaError: 始终抛出。
        """
        nonlocal attempts
        attempts += 1
        raise PluginQuotaError("quota exceeded")

    with pytest.raises(PluginQuotaError), patch("src.apps.workers.retry.time.sleep") as sleep:
        with_retry(
            operation,
            is_retryable=lambda error: not isinstance(error, PluginQuotaError),
        )

    assert attempts == 1
    sleep.assert_not_called()


def test_worker_defers_retryable_plugin_failure_instead_of_terminalizing():
    """验证可重试的插件失败会被延后重新入队。"""
    from unittest.mock import Mock

    persist_result = Mock()
    release_lock = Mock()
    task = {
        "queue": "plugin-scheduler",
        "retryable_error_attempts": 2,
    }
    error = PluginUnavailableError("accounting is settling", retry_after=5)

    with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue, patch.object(
        WorkerRunner, "_release_idempotency_lock", release_lock
    ):
        assert WorkerRunner._defer_retryable_error(
            task,
            task_id="11111111-1111-4111-8111-111111111111",
            task_type="plugin.repository.create",
            payload={"project_id": "project"},
            idempotency_key="repository-create",
            source_dlq_task_id="",
            error=error,
            persist_result=persist_result,
        ) is True

    enqueue.assert_called_once()
    assert enqueue.call_args.kwargs["delay_seconds"] == 5
    assert enqueue.call_args.kwargs["retryable_error_attempts"] == 3
    persist_result.assert_called_once()
    assert persist_result.call_args.args[0]["status"] == "deferred"
    release_lock.assert_called_once_with(
        "repository-create", "11111111-1111-4111-8111-111111111111"
    )


def test_worker_defers_retryable_sandbox_wrapped_plugin_failure():
    """验证沙箱包装后的可重试插件错误会按 ``retry_after`` 延后重派。"""
    from src.apps.plugin.core.sandbox import PluginExecutionError
    from unittest.mock import Mock

    persist_result = Mock()
    error = PluginExecutionError(
        "plugin-a",
        "project storage accounting is stale",
        "StorageAdmissionDenied",
        retryable=True,
        retry_after=5,
    )

    with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue, patch.object(
        WorkerRunner, "_release_idempotency_lock"
    ):
        assert WorkerRunner._defer_retryable_error(
            {"queue": "default"},
            task_id="22222222-2222-4222-8222-222222222222",
            task_type="plugin.operation",
            payload={},
            idempotency_key="workspace-operation",
            source_dlq_task_id="",
            error=error,
            persist_result=persist_result,
        ) is True

    assert enqueue.call_args.kwargs["delay_seconds"] == 5


def test_worker_defers_retryable_host_task_failure():
    """验证宿主任务抛出的可重试 ``RetryableTaskError`` 会被延后重新入队。"""
    from unittest.mock import Mock

    from src.apps.workers.errors import RetryableTaskError

    persist_result = Mock()
    with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue, patch.object(
        WorkerRunner, "_release_idempotency_lock"
    ):
        assert WorkerRunner._defer_retryable_error(
            {"queue": "default"},
            task_id="33333333-3333-4333-8333-333333333333",
            task_type="node_manager.terminal_record.archive",
            payload={"node_uuid": "node", "session_id": "session"},
            idempotency_key="terminal-record",
            source_dlq_task_id="",
            error=RetryableTaskError("S3 temporarily unavailable", retry_after=30),
            persist_result=persist_result,
        ) is True

    assert enqueue.call_args.kwargs["delay_seconds"] == 30
    assert enqueue.call_args.kwargs["retryable_error_attempts"] == 1
    assert persist_result.call_args.args[0]["status"] == "deferred"
