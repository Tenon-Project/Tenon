"""插件网关速率限制的退避契约：限流必须可重试并携带窗口剩余时长。"""
from __future__ import annotations

import inspect
import threading
import time

import pytest


def _adapter():
    """构造仅带速率窗口状态的最小网关替身。"""
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    adapter = PluginCapabilityGateway.__new__(PluginCapabilityGateway)
    adapter._rate_lock = threading.RLock()
    adapter._rate_windows = {}
    return adapter


def test_rate_limit_error_is_retryable_with_window_ttl():
    """超过滑动窗口上限时抛 PluginRateLimitError（retryable=True、retry_after>0），
    worker 据此按窗口剩余时长退避重派；裸 PermissionError 会被判不可重试，
    打挂熔断并把任务刷进死信队列（实测 50 条积压）。"""
    adapter = _adapter()

    for _ in range(2):
        adapter._check_rate("contract.call", max_calls=2, window_seconds=10.0)

    with pytest.raises(Exception) as caught:
        adapter._check_rate("contract.call", max_calls=2, window_seconds=10.0)

    error = caught.value
    assert type(error).__name__ == 'PluginRateLimitError'
    assert error.retryable is True
    assert isinstance(error.retry_after, int) and 0 < error.retry_after <= 11
    # 窗口内首次拒绝的等待必须接近窗口剩余时长，而非固定拍脑袋值。
    bucket = adapter._rate_windows["contract.call"]
    assert error.retry_after >= int(bucket[0] + 10.0 - time.monotonic())


def test_sandbox_wraps_rate_limit_as_retryable_execution_error():
    """跨插件调用被沙箱包装后必须保留可重试语义，否则 runner 的 defer 判定失效。"""
    from src.apps.plugin.core.sandbox import _plugin_retry_metadata
    from src.plugin_sdk.errors import PluginRateLimitError

    retryable, retry_after = _plugin_retry_metadata(PluginRateLimitError(retry_after=9))
    assert retryable is True
    assert retry_after == 9


def test_check_rate_within_window_returns_none():
    """验证窗口内未超限的调用放行，且默认调用上限为 60。"""
    adapter = _adapter()
    assert adapter._check_rate("contract.ok", max_calls=5, window_seconds=30.0) is None
    signature = inspect.signature(adapter._check_rate)
    assert signature.parameters["max_calls"].default == 60
