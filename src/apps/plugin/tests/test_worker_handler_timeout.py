"""Worker handler 超时覆盖契约测试。

沙箱默认 30s 超时对长任务（wheelhouse 构建等分钟级依赖下载）不可行。
``register_handler`` 契约支持可选 ``timeout_seconds``：经 SDK → 宿主
worker port → ``PluginSandbox.execute_safe`` 贯穿覆盖默认值。
"""
from __future__ import annotations

import time

import pytest

from src.apps.plugin.core.sandbox import PluginSandbox

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fresh_sandbox():
    PluginSandbox._instance = None
    yield
    PluginSandbox._instance = None


def test_execute_safe_timeout_override_bounds_long_task() -> None:
    """显式 timeout 覆盖默认 30s：2s 超时对 5s 任务应在数秒内失败。"""
    sandbox = PluginSandbox()

    def long_task():
        time.sleep(5)
        return "never"

    started = time.monotonic()
    with pytest.raises(Exception, match="执行超时"):
        sandbox.execute_safe(
            "timeout-test-plugin",
            long_task,
            permissions=[],
            timeout=2,
        )
    elapsed = time.monotonic() - started
    assert elapsed < 4.5, f"超时覆盖未生效，实际耗时 {elapsed:.1f}s"


def test_resolve_timeout_prefers_explicit_override() -> None:
    sandbox = PluginSandbox()
    sandbox.set_timeout("plugin-a", 120)
    assert sandbox._resolve_timeout("plugin-a", None) == 120
    assert sandbox._resolve_timeout("plugin-a", 3600) == 3600
    assert sandbox._resolve_timeout("plugin-b", None) == 30


def test_resolve_timeout_rejects_invalid_override() -> None:
    sandbox = PluginSandbox()
    with pytest.raises(ValueError):
        sandbox._resolve_timeout("plugin-a", 0)
    with pytest.raises(ValueError):
        sandbox._resolve_timeout("plugin-a", 4000)


class _Ctx:
    def __init__(self):
        self.permissions = ("worker.handler",)
        self.plugin_dir = ""
        self.sandbox_disabled = False
        self.plugin_id = "timeout-plugin"

    def has_permission(self, permission: str) -> bool:
        return permission in self.permissions


def _make_port():
    from src.apps.plugin.core.worker_port import PluginWorkerPortAdapter

    plugin = type("P", (), {"plugin_id": "timeout-plugin"})()
    return PluginWorkerPortAdapter(plugin, _Ctx())


def test_worker_port_rejects_out_of_range_timeout() -> None:
    port = _make_port()
    with pytest.raises(ValueError):
        port.register_handler("timeout_plugin.too_small", lambda: None, timeout_seconds=10)
    with pytest.raises(ValueError):
        port.register_handler("timeout_plugin.too_large", lambda: None, timeout_seconds=7200)


def test_worker_port_accepts_timeout_seconds_for_long_tasks() -> None:
    port = _make_port()

    captured: dict = {}

    def fake_register(task_name, wrapped, owner=None):
        captured["wrapped"] = wrapped
        return wrapped

    from src.apps.workers import task_queue

    original = task_queue.register_handler
    task_queue.register_handler = fake_register
    try:
        port.register_handler(
            "timeout_plugin.build",
            lambda: "ok",
            timeout_seconds=3600,
        )
    finally:
        task_queue.register_handler = original
    assert "wrapped" in captured
