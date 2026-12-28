"""插件同步执行器的容量背压契约。

覆盖两件事：
1. 容量耗尽不再“立即失败”，而是在排队窗口内等待；窗口耗尽才抛
   可重试异常，避免突发并发被误判为服务端内部错误。
2. 路由层把该类异常翻译为 429/503 并携带 ``Retry-After``，而不是 500。
"""

from __future__ import annotations

import threading
import time

import pytest
from rest_framework.response import Response

from src.apps.plugin.api import plugin_api, responses as plugin_responses
from src.apps.plugin.core import sandbox


def _capacity_error(plugin_id: str = 'sample-plugin') -> sandbox.PluginExecutionError:
    """构造可重试的同步执行容量耗尽异常。"""
    return sandbox.PluginExecutionError(
        plugin_id,
        '同步执行容量已耗尽',
        sandbox.PLUGIN_SYNC_CAPACITY_ERROR_TYPE,
        retryable=True,
        retry_after=sandbox.PLUGIN_SYNC_CAPACITY_RETRY_AFTER,
    )


def test_execute_safe_waits_for_freed_slot_instead_of_failing_immediately(monkeypatch):
    """运行中的任务释放槽位后，排队请求必须成功而不是立刻报容量耗尽。"""
    instance = sandbox.PluginSandbox()
    original_slots = instance._sync_execution_slots
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(instance, '_sync_execution_slots', slots)

    started = threading.Event()
    release = threading.Event()

    def blocking_handler():
        """占位处理器：占用槽位直到测试释放信号。"""
        started.set()
        assert release.wait(10), '测试信号未释放'
        return 'first'

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(sandbox, 'PLUGIN_SYNC_QUEUE_TIMEOUT_SECONDS', 10.0)
        holder = threading.Thread(target=lambda: instance.execute_safe('sample-plugin', blocking_handler))
        holder.start()
        try:
            assert started.wait(10), '占用槽位的任务未启动'
            result: dict[str, object] = {}

            def queued_call():
                """排队请求体：执行结果或异常写入共享字典。"""
                try:
                    result['value'] = instance.execute_safe('sample-plugin', lambda: 'second')
                except Exception as exc:  # pragma: no cover - 失败时才走这里
                    result['error'] = exc

            waiter = threading.Thread(target=queued_call)
            waiter.start()
            time.sleep(0.2)
            assert waiter.is_alive(), '排队请求应等待槽位而不是立即失败'
            release.set()
            holder.join(10)
            waiter.join(10)
            assert result.get('value') == 'second'
        finally:
            release.set()
            holder.join(10)
            instance._sync_execution_slots = original_slots


def test_execute_safe_reports_retryable_capacity_error_after_queue_timeout(monkeypatch):
    """排队窗口耗尽后必须抛出可重试的容量异常，并带上 retry_after。"""
    instance = sandbox.PluginSandbox()
    original_slots = instance._sync_execution_slots
    monkeypatch.setattr(instance, '_sync_execution_slots', threading.BoundedSemaphore(0))

    try:
        with pytest.raises(sandbox.PluginExecutionError) as captured:
            instance.execute_safe('sample-plugin', lambda: 'never')
    finally:
        instance._sync_execution_slots = original_slots

    error = captured.value
    assert error.error_type == sandbox.PLUGIN_SYNC_CAPACITY_ERROR_TYPE
    assert error.retryable is True
    assert error.retry_after == sandbox.PLUGIN_SYNC_CAPACITY_RETRY_AFTER


@pytest.mark.parametrize(
    ('error', 'expected_status'),
    [
        (_capacity_error(), 429),
        (sandbox.PluginExecutionError('sample-plugin', '执行超时 (30s)', 'TimeoutError'), 503),
        (sandbox.PluginExecutionError('sample-plugin', 'boom', 'ValueError'), None),
        (ValueError('plain'), None),
    ],
)
def test_backpressure_classification(error, expected_status):
    """只有容量与超时两类沙箱异常被识别为背压。"""
    classified = plugin_api._plugin_execution_backpressure(error)
    if expected_status is None:
        assert classified is None
    else:
        status, retry_after = classified
        assert status == expected_status
        assert retry_after >= 1


def test_overloaded_response_carries_retry_after_and_structured_code():
    """降级响应必须是 429/503 + Retry-After + 可重试结构化错误。"""
    response = plugin_responses.plugin_overloaded(
        'sample-plugin',
        '插件接口繁忙',
        _capacity_error(),
        status=429,
        retry_after=3,
        route='projects',
        method='GET',
    )

    assert isinstance(response, Response)
    assert response.status_code == 429
    assert response['Retry-After'] == '3'
    payload = response.data
    assert payload['status'] == 0
    assert payload['code'] == 'PLUGIN_OVERLOADED'
    detail = payload['data']['error']
    assert detail['plugin_id'] == 'sample-plugin'
    assert detail['retryable'] is True
    assert detail['retry_after'] == 3
    assert detail['route'] == 'projects'


def test_timeout_maps_to_temporarily_unavailable_code():
    """超时降级使用 503 与独立错误码，便于客户端区分限流与暂不可用。"""
    response = plugin_responses.plugin_overloaded(
        'sample-plugin',
        '插件接口繁忙',
        sandbox.PluginExecutionError('sample-plugin', '执行超时 (30s)', 'TimeoutError'),
        status=503,
        retry_after=1,
    )

    assert response.status_code == 503
    assert response['Retry-After'] == '1'
    assert response.data['code'] == 'PLUGIN_TEMPORARILY_UNAVAILABLE'
