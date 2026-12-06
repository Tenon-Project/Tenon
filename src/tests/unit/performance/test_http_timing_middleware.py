from types import SimpleNamespace
from unittest.mock import patch

from src.apps.performance.enforcer import HttpTimingMiddleware


def _request(method: str = "GET", path: str = "/api/example") -> SimpleNamespace:
    return SimpleNamespace(method=method, path=path)


def test_http_timing_does_not_treat_p95_as_per_request_limit() -> None:
    middleware = HttpTimingMiddleware(lambda request: object())

    with (
        patch("src.apps.performance.enforcer.time.monotonic", side_effect=[1.0, 1.100]),
        patch("src.apps.performance.enforcer.Log.warning") as warning,
    ):
        middleware(_request())

    warning.assert_not_called()


def test_http_timing_warns_on_single_request_outlier() -> None:
    middleware = HttpTimingMiddleware(lambda request: object())

    with (
        patch("src.apps.performance.enforcer.time.monotonic", side_effect=[1.0, 1.400]),
        patch("src.apps.performance.enforcer.Log.warning") as warning,
    ):
        middleware(_request())

    warning.assert_called_once()
    assert "单请求异常阈值" in warning.call_args.args[0]


def test_http_timing_ignores_plugin_static_asset_cold_loads() -> None:
    middleware = HttpTimingMiddleware(lambda request: object())

    with (
        patch("src.apps.performance.enforcer.time.monotonic", side_effect=[1.0, 2.0]),
        patch("src.apps.performance.enforcer.Log.warning") as warning,
    ):
        middleware(_request(path="/api/plugins/example-plugin/static/components/Page.vue"))

    warning.assert_not_called()
