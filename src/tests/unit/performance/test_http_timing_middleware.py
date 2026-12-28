"""HTTP 计时中间件的耗时告警行为测试。

验证 P95 口径不被当作单请求上限、单请求异常阈值触发告警、
插件静态资源冷加载不计入告警。
"""
from types import SimpleNamespace
from unittest.mock import patch

from src.apps.performance.enforcer import HttpTimingMiddleware


def _request(method: str = "GET", path: str = "/api/example") -> SimpleNamespace:
    """构造模拟 HTTP 请求对象。"""
    return SimpleNamespace(method=method, path=path)


def test_http_timing_does_not_treat_p95_as_per_request_limit() -> None:
    """单次耗时未超单请求阈值时不触发告警。"""
    middleware = HttpTimingMiddleware(lambda request: object())

    with (
        patch("src.apps.performance.enforcer.time.monotonic", side_effect=[1.0, 1.100]),
        patch("src.apps.performance.enforcer.Log.warning") as warning,
    ):
        middleware(_request())

    warning.assert_not_called()


def test_http_timing_warns_on_single_request_outlier() -> None:
    """单请求耗时超过异常阈值时触发告警。"""
    middleware = HttpTimingMiddleware(lambda request: object())

    with (
        patch("src.apps.performance.enforcer.time.monotonic", side_effect=[1.0, 1.400]),
        patch("src.apps.performance.enforcer.Log.warning") as warning,
    ):
        middleware(_request())

    warning.assert_called_once()
    assert "单请求异常阈值" in warning.call_args.args[0]


def test_http_timing_ignores_plugin_static_asset_cold_loads() -> None:
    """插件静态资源冷加载的高耗时不触发告警。"""
    middleware = HttpTimingMiddleware(lambda request: object())

    with (
        patch("src.apps.performance.enforcer.time.monotonic", side_effect=[1.0, 2.0]),
        patch("src.apps.performance.enforcer.Log.warning") as warning,
    ):
        middleware(_request(path="/api/plugins/example-plugin/static/components/Page.vue"))

    warning.assert_not_called()
