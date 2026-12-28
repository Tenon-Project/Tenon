"""RequestContextMiddleware 高频内部端点日志降级测试。

健康探测 / 网关策略同步 / 运行时心跳每 10~30 秒命中一次，成功请求按 INFO
打印会刷满生产日志，故成功（2xx）时降级为 DEBUG；失败（非 2xx）仍按 INFO
输出，避免掩盖真实故障。低频端点（含 /_internal/runtime/ 下的生命周期操作）
不受影响。
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

from django.test import SimpleTestCase

from src.middleware.RequestContextMiddleware import (
    RequestContextMiddleware,
    _is_high_frequency_internal,
)


class _FakeResponse:
    """最小响应对象：同时支持属性访问（status_code）与下标写入（响应头）。"""

    def __init__(self, status_code: int) -> None:
        """保存状态码并准备空的响应头容器。"""
        self.status_code = status_code
        self.headers: dict[str, str] = {}

    def __setitem__(self, key: str, value: str) -> None:
        """按下标写入方式记录响应头。"""
        self.headers[key] = value


class _RecordingLog:
    """记录 debug/info 调用的日志替身，避免依赖 loguru sink 的传递形态。"""

    def __init__(self) -> None:
        """初始化空的调用记录列表。"""
        self.calls: list[tuple[str, str]] = []

    def bind(self, **_kwargs: object):
        """绑定上下文字段后返回自身，不改变记录形态。"""
        return self

    def debug(self, line: str) -> None:
        """记录一条 DEBUG 级日志。"""
        self.calls.append(("DEBUG", line))

    def info(self, line: str) -> None:
        """记录一条 INFO 级日志。"""
        self.calls.append(("INFO", line))


def _logged_level(path: str, status_code: int, method: str = "GET") -> str:
    """以指定路径与状态码走一遍中间件，返回实际使用的日志级别。"""
    request = SimpleNamespace(
        META={
            "REMOTE_ADDR": "127.0.0.1",
            "HTTP_USER_AGENT": "unit-test",
            "HTTP_ACCEPT_LANGUAGE": "zh-hans",
        },
        path=path,
        method=method,
        scheme="http",
        get_host=lambda: "panel.example.test",
    )
    recorder = _RecordingLog()
    middleware = RequestContextMiddleware(lambda _req: _FakeResponse(status_code))
    with patch("src.middleware.RequestContextMiddleware.Log", recorder):
        middleware(request)
    assert len(recorder.calls) == 1, f"预期恰好一条请求日志，实际: {recorder.calls}"
    return recorder.calls[0][0]


class HighFrequencyLogDowngradeTest(SimpleTestCase):
    """高频内部端点的日志级别降级判定。"""

    def test_is_high_frequency_internal_matches_exact_paths_only(self):
        """仅精确匹配高频路径，前缀与相邻路径不得误伤。"""
        self.assertTrue(_is_high_frequency_internal("/healthz"))
        self.assertTrue(_is_high_frequency_internal("/api/auth/node/method-policies"))
        self.assertTrue(_is_high_frequency_internal("/_internal/runtime/hosts/heartbeat"))
        # 前缀/相邻路径不得误伤：低频生命周期操作必须保持 INFO 可见。
        self.assertFalse(_is_high_frequency_internal("/healthz/x"))
        self.assertFalse(_is_high_frequency_internal("/api/auth/node/method-policies/extra"))
        self.assertFalse(_is_high_frequency_internal("/_internal/runtime/hosts/start"))
        self.assertFalse(_is_high_frequency_internal("/api/nodes/1/overview"))

    def test_successful_high_frequency_request_logs_at_debug(self):
        """高频端点返回 2xx 时日志降级为 DEBUG。"""
        self.assertEqual(_logged_level("/healthz", 200), "DEBUG")
        self.assertEqual(_logged_level("/api/auth/node/method-policies", 200), "DEBUG")
        self.assertEqual(_logged_level("/_internal/runtime/hosts/heartbeat", 200), "DEBUG")

    def test_failed_high_frequency_request_stays_at_info(self):
        """高频端点失败时仍按 INFO 输出，不掩盖故障。"""
        self.assertEqual(_logged_level("/healthz", 500), "INFO")
        self.assertEqual(_logged_level("/api/auth/node/method-policies", 401), "INFO")

    def test_redirect_high_frequency_request_stays_at_info(self):
        """高频端点重定向不视为成功，保持 INFO。"""
        # 3xx 同样不降级：仅 2xx 才降 DEBUG，避免把重定向当作"成功"静默。
        self.assertEqual(_logged_level("/healthz", 302), "INFO")

    def test_regular_business_request_stays_at_info(self):
        """普通业务接口不受降级影响，保持 INFO。"""
        self.assertEqual(_logged_level("/api/nodes/1/overview", 200), "INFO")

    def test_low_frequency_internal_lifecycle_stays_at_info(self):
        """低频的内部生命周期操作保持 INFO 可见。"""
        self.assertEqual(_logged_level("/_internal/runtime/hosts/start", 200), "INFO")
