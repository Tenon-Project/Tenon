"""Worker handler 超时覆盖契约测试。

沙箱默认 30s 超时对长任务（wheelhouse 构建等分钟级依赖下载）不可行。
``register_handler`` 契约支持可选 ``timeout_seconds``：经 SDK → 宿主
worker port → ``PluginSandbox.execute_safe`` 贯穿覆盖默认值。
"""
from __future__ import annotations

import time

import pytest

from src.apps.plugin.core.loader import manifest_execution_timeout_seconds
from src.apps.plugin.core.sandbox import PluginSandbox

pytestmark = pytest.mark.unit


@pytest.fixture(autouse=True)
def _fresh_sandbox():
    """每个用例前后重置 PluginSandbox 单例，避免用例间互相干扰。"""
    PluginSandbox._instance = None
    yield
    PluginSandbox._instance = None


def test_execute_safe_timeout_override_bounds_long_task() -> None:
    """显式 timeout 覆盖默认 30s：2s 超时对 5s 任务应在数秒内失败。"""
    sandbox = PluginSandbox()

    def long_task():
        """睡眠 5 秒的长任务，用于触发显式超时。"""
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
    """超时解析优先级：显式覆盖值 > 插件配置值 > 沙箱默认 30s。"""
    sandbox = PluginSandbox()
    sandbox.set_timeout("plugin-a", 120)
    assert sandbox._resolve_timeout("plugin-a", None) == 120
    assert sandbox._resolve_timeout("plugin-a", 3600) == 3600
    assert sandbox._resolve_timeout("plugin-b", None) == 30


def test_resolve_timeout_rejects_invalid_override() -> None:
    """越界的超时覆盖值（0 或超过上限）必须被拒绝。"""
    sandbox = PluginSandbox()
    with pytest.raises(ValueError):
        sandbox._resolve_timeout("plugin-a", 0)
    with pytest.raises(ValueError):
        sandbox._resolve_timeout("plugin-a", 4000)


def test_manifest_execution_timeout_defaults_to_none() -> None:
    """未声明 runtime.execution_timeout_seconds 时沿用沙箱默认值。"""
    assert manifest_execution_timeout_seconds({}) is None
    assert manifest_execution_timeout_seconds({'runtime': {'profile': 'in_process_restricted'}}) is None


def test_manifest_execution_timeout_accepts_declared_value() -> None:
    """跨节点分钟级 prepare 可在 manifest 中声明放宽后的执行超时。"""
    manifest = {'runtime': {'execution_timeout_seconds': 1900}}
    assert manifest_execution_timeout_seconds(manifest) == 1900


@pytest.mark.parametrize('value', [0, 3601, -1, '60', True, 1.5])
def test_manifest_execution_timeout_rejects_invalid_value(value: object) -> None:
    """布尔、字符串、浮点和越界值都必须在加载期被拒绝。"""
    with pytest.raises(ValueError, match='execution_timeout_seconds'):
        manifest_execution_timeout_seconds({'runtime': {'execution_timeout_seconds': value}})


def test_manifest_execution_timeout_rejects_non_mapping_runtime() -> None:
    """runtime 必须是对象，避免清单结构错误被静默忽略。"""
    with pytest.raises(ValueError, match='runtime'):
        manifest_execution_timeout_seconds({'runtime': 'trusted_builtin'})


def test_reset_timeout_restores_sandbox_default() -> None:
    """插件清单移除声明后必须清除旧的放宽值。"""
    sandbox = PluginSandbox()
    sandbox.set_timeout('plugin-a', 1900)
    sandbox.reset_timeout('plugin-a')
    assert sandbox._resolve_timeout('plugin-a', None) == 30


class _Ctx:
    """worker port 测试用轻量上下文桩：提供权限判断与插件身份。"""

    def __init__(self):
        """初始化默认的权限集合与插件标识字段。"""
        self.permissions = ("worker.handler",)
        self.plugin_dir = ""
        self.sandbox_disabled = False
        self.plugin_id = "timeout-plugin"

    def has_permission(self, permission: str) -> bool:
        """判断指定权限是否在预设权限集合内。"""
        return permission in self.permissions


def _make_port():
    """构造携带桩上下文的 PluginWorkerPortAdapter 实例。"""
    from src.apps.plugin.core.worker_port import PluginWorkerPortAdapter

    plugin = type("P", (), {"plugin_id": "timeout-plugin"})()
    return PluginWorkerPortAdapter(plugin, _Ctx())


def test_worker_port_rejects_out_of_range_timeout() -> None:
    """注册处理器时超出 worker 允许范围的超时必须被拒绝。"""
    port = _make_port()
    with pytest.raises(ValueError):
        port.register_handler("timeout_plugin.too_small", lambda: None, timeout_seconds=10)
    with pytest.raises(ValueError):
        port.register_handler("timeout_plugin.too_large", lambda: None, timeout_seconds=7200)


def test_worker_port_accepts_timeout_seconds_for_long_tasks() -> None:
    """允许范围内的长任务超时声明应透传到 worker 任务注册。"""
    port = _make_port()

    captured: dict = {}

    def fake_register(task_name, wrapped, owner=None):
        """worker 注册函数桩：仅捕获被包装的处理器。"""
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
