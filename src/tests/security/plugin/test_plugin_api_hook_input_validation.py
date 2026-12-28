"""插件 Hook/API 传入校验测试 — 验证 call_plugin_api / trigger_plugin_hook 的 payload
校验、SDK adapter 的参数验证、以及 cache 操作的类型安全。

核心不变量：
1. call_plugin_api / trigger_plugin_hook 拒绝不可序列化/超限的 payload
2. SDK adapter 不再暴露旧自由 cache 操作
3. 跨插件调用的 payload 校验与运行时执行行为一致
"""
from __future__ import annotations

import io
from unittest.mock import MagicMock, patch

import pytest

from src.apps.plugin.core.registry import PluginRegistry


def _make_registry_with_api_and_hook():
    """创建一个注册了 API 和 Hook 的 mock registry。"""
    registry = PluginRegistry()

    mock_plugin = MagicMock()
    mock_plugin.plugin_id = "target-plugin"
    mock_context = MagicMock()
    mock_context.permissions = ["plugin.api", "plugin.hook"]
    mock_context.sandbox_disabled = True
    mock_context.plugin_dir = "/tmp/target"

    registry._plugins["target-plugin"] = mock_plugin
    registry._plugin_contexts["target-plugin"] = mock_context
    registry._plugin_apis["target-plugin"] = {
        "list_items": {
            "name": "list_items",
            "handler": lambda *a, **kw: {"result": "ok"},
            "description": "列出项目",
        },
    }
    registry._plugin_hooks["target-plugin"] = {
        "on_data": {
            "name": "on_data",
            "handler": lambda *a, **kw: {"result": "ok"},
            "description": "数据事件",
        },
    }
    registry._plugin_dependencies["caller-plugin"] = [{"id": "target-plugin"}]
    registry._plugin_dependencies["target-plugin"] = [{"id": "caller-plugin"}]

    caller_plugin = MagicMock()
    caller_plugin.plugin_id = "caller-plugin"
    caller_context = MagicMock()
    caller_context.permissions = [
        "plugin.api", "plugin.hook",
        "plugin.api:target-plugin.*", "plugin.hook:target-plugin.*",
    ]
    caller_context.sandbox_disabled = True
    caller_context.plugin_dir = "/tmp/caller"

    registry._plugins["caller-plugin"] = caller_plugin
    registry._plugin_contexts["caller-plugin"] = caller_context

    # Mock _is_enabled_plugin 以避免数据库访问
    registry._is_enabled_plugin = lambda pid: True

    return registry


class TestCallPluginApiPayloadValidation:
    """验证 call_plugin_api 拒绝不可序列化/超限的 payload。"""

    def setup_method(self):
        """为每个测试方法构建带 API 与 Hook 的 registry。"""
        self.registry = _make_registry_with_api_and_hook()

    def test_normal_payload_passes(self):
        """正常可序列化 payload 通过校验。"""
        # 因为 handler 在 sandbox 中执行，需要 mock _invoke_plugin_callable_sync
        with patch.object(self.registry, '_invoke_plugin_callable_sync', return_value={"result": "ok"}):
            result = self.registry.call_plugin_api(
                "caller-plugin", "target-plugin", "list_items",
                {"key": "value"}, count=10,
            )
            assert result == {"result": "ok"}

    def test_rejects_callable_arg(self):
        """传入 callable 作为 arg 时被拒绝。"""
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.call_plugin_api(
                "caller-plugin", "target-plugin", "list_items",
                lambda: None,
            )

    def test_rejects_file_object_arg(self):
        """传入 file 对象作为 arg 时被拒绝。"""
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.call_plugin_api(
                "caller-plugin", "target-plugin", "list_items",
                io.StringIO("test"),
            )

    def test_rejects_callable_kwarg_value(self):
        """传入 callable 作为 kwarg 值时被拒绝。"""
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.call_plugin_api(
                "caller-plugin", "target-plugin", "list_items",
                handler=lambda: None,
            )

    def test_rejects_non_string_dict_key_in_payload(self):
        """传入非字符串键的 dict 作为 payload 时被拒绝。"""
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.call_plugin_api(
                "caller-plugin", "target-plugin", "list_items",
                {1: "value"},
            )

    def test_rejects_too_many_args(self):
        """位置参数数量超过限制时被拒绝。"""
        from src.plugin_sdk.validation import MAX_CALL_ARGS
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.call_plugin_api(
                "caller-plugin", "target-plugin", "list_items",
                *list(range(MAX_CALL_ARGS + 1)),
            )

    def test_rejects_oversized_kwargs(self):
        """kwargs 序列化后超过大小限制时被拒绝。"""
        from src.plugin_sdk.validation import MAX_KWARGS_SERIALIZED_BYTES
        big_data = "x" * (MAX_KWARGS_SERIALIZED_BYTES + 1)
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.call_plugin_api(
                "caller-plugin", "target-plugin", "list_items",
                data=big_data,
            )


class TestTriggerPluginHookPayloadValidation:
    """验证 trigger_plugin_hook 同样拒绝不可序列化/超限的 payload。"""

    def setup_method(self):
        """为每个测试方法构建带 API 与 Hook 的 registry。"""
        self.registry = _make_registry_with_api_and_hook()

    def test_normal_payload_passes(self):
        """正常可序列化 payload 通过校验。"""
        with patch.object(self.registry, '_invoke_plugin_callable_sync', return_value={"result": "ok"}):
            result = self.registry.trigger_plugin_hook(
                "caller-plugin", "target-plugin", "on_data",
                {"event": "created"},
            )
            assert result == {"result": "ok"}

    def test_rejects_callable_arg(self):
        """传入 callable 作为 Hook payload 时被拒绝。"""
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.trigger_plugin_hook(
                "caller-plugin", "target-plugin", "on_data",
                lambda: None,
            )

    def test_rejects_callable_kwarg_value(self):
        """传入 callable 作为 Hook kwargs 值时被拒绝。"""
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.trigger_plugin_hook(
                "caller-plugin", "target-plugin", "on_data",
                callback=lambda: None,
            )

    def test_rejects_set_in_payload(self):
        """set 不是 JSON 可序列化类型，应被拒绝。"""
        with pytest.raises(ValueError, match="payload 校验失败"):
            self.registry.trigger_plugin_hook(
                "caller-plugin", "target-plugin", "on_data",
                {1, 2, 3},
            )


class TestRemovedSdkAdapterCacheSurface:
    """验证 SDK v3 gateway 不会恢复自由 cache 兼容方法。"""

    def _make_gateway(self):
        """构建携带 cache 权限声明的能力网关实例。"""
        from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
        plugin = MagicMock()
        plugin.plugin_id = "test-plugin"
        plugin.context = MagicMock()
        plugin.context.permissions = ["cache.read", "cache.write"]
        plugin.context.sandbox_disabled = True
        plugin.context.cache_keys = ()
        manifest = {}
        return PluginCapabilityGateway(plugin, manifest)

    def test_legacy_cache_methods_are_absent(self):
        """旧版自由 cache 兼容方法已从网关类型上移除。"""
        gw = self._make_gateway()
        for name in ("_cache_get", "_cache_set", "_cache_add", "_cache_delete"):
            assert name not in type(gw).__dict__
            assert not hasattr(gw, name)


class TestSdkAdapterPluginCallValidation:
    """验证 SDK adapter 跨插件调用操作的参数验证。"""

    def _make_gateway(self):
        """构建携带跨插件调用权限的能力网关实例。"""
        from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
        plugin = MagicMock()
        plugin.plugin_id = "test-plugin"
        plugin.context = MagicMock()
        plugin.context.permissions = ["plugin.api", "plugin.hook"]
        plugin.context.sandbox_disabled = True
        manifest = {}
        return PluginCapabilityGateway(plugin, manifest)

    def test_call_api_rejects_none_plugin_id(self):
        """插件 id 为 None 时被拒绝。"""
        gw = self._make_gateway()
        with pytest.raises(TypeError, match="非空字符串"):
            gw._plugins_call_api(None, "list")

    def test_call_api_rejects_empty_plugin_id(self):
        """插件 id 为空字符串时被拒绝。"""
        gw = self._make_gateway()
        with pytest.raises(TypeError, match="非空字符串"):
            gw._plugins_call_api("", "list")

    def test_call_api_rejects_none_api_name(self):
        """API 名为 None 时被拒绝。"""
        gw = self._make_gateway()
        with pytest.raises(TypeError, match="非空字符串"):
            gw._plugins_call_api("target", None)

    def test_call_api_rejects_int_plugin_id(self):
        """插件 id 为整数时被拒绝。"""
        gw = self._make_gateway()
        with pytest.raises(TypeError, match="非空字符串"):
            gw._plugins_call_api(42, "list")

    def test_call_api_translates_only_standard_sdk_errors(self, monkeypatch):
        """仅标准 SDK 错误被翻译为脱敏的 PluginUnavailableError，上游细节不外泄。"""
        from src.apps.plugin.base import BasePlugin
        from src.apps.plugin.core.sandbox import PluginExecutionError
        from src.plugin_sdk.errors import PluginUnavailableError

        def unavailable(*_args, **_kwargs):
            """桩函数：抛出带敏感上游细节的沙箱执行错误。"""
            raise PluginExecutionError(
                "target",
                "sensitive upstream detail",
                "PluginUnavailableError",
                retryable=True,
                retry_after=3,
            )

        monkeypatch.setattr(BasePlugin, "call_plugin_api", unavailable)
        with pytest.raises(PluginUnavailableError) as captured:
            self._make_gateway()._plugins_call_api("target", "operation")
        assert captured.value.message == "target plugin call failed"
        assert captured.value.retryable is True
        assert captured.value.retry_after == 3
        assert "sensitive upstream detail" not in str(captured.value)

    def test_delegated_quota_unconfigured_keeps_safe_actionable_type(self, monkeypatch):
        """委托调用的配额未配置错误被翻译为安全可操作的不可用错误，不泄漏细节。"""
        from src.apps.plugin.base import BasePlugin
        from src.apps.plugin.core.sandbox import PluginSandbox
        from src.plugin_sdk.errors import PluginQuotaUnconfiguredError, PluginUnavailableError

        def handler():
            """桩处理器：抛出配额未配置错误。"""
            raise PluginQuotaUnconfiguredError("sensitive upstream detail")

        def unavailable(*_args, **_kwargs):
            """桩函数：经沙箱安全执行包装上述处理器。"""
            return PluginSandbox().execute_safe("target", handler)

        monkeypatch.setattr("src.apps.plugin.core.crash_dump.capture_plugin_error_dump", lambda *a, **kw: None)
        monkeypatch.setattr(BasePlugin, "call_plugin_api_delegated", unavailable)
        with pytest.raises(PluginUnavailableError) as captured:
            self._make_gateway()._plugins_call_api_delegated("target", "operation", "reference", "purpose")
        assert captured.value.code == "PLUGIN_QUOTA_UNCONFIGURED"
        assert captured.value.message == "target plugin call failed"
        assert captured.value.retryable is False
        assert captured.value.details == {}

    def test_call_api_preserves_untyped_execution_failures(self, monkeypatch):
        """非标准类型的执行失败原样透传，不被吞掉或改写。"""
        from src.apps.plugin.base import BasePlugin
        from src.apps.plugin.core.sandbox import PluginExecutionError

        failure = PluginExecutionError(
            "target",
            "implementation bug",
            "RuntimeError",
        )

        def broken(*_args, **_kwargs):
            """桩函数：抛出预构造的执行失败对象。"""
            raise failure

        monkeypatch.setattr(BasePlugin, "call_plugin_api", broken)
        with pytest.raises(PluginExecutionError) as captured:
            self._make_gateway()._plugins_call_api("target", "operation")
        assert captured.value is failure

    def test_trigger_hook_rejects_none_plugin_id(self):
        """插件 id 为 None 的 Hook 触发被拒绝。"""
        gw = self._make_gateway()
        with pytest.raises(TypeError, match="非空字符串"):
            gw._plugins_trigger_hook(None, "on_data")

    def test_trigger_hook_rejects_empty_hook_name(self):
        """Hook 名为空字符串时被拒绝。"""
        gw = self._make_gateway()
        with pytest.raises(TypeError, match="非空字符串"):
            gw._plugins_trigger_hook("target", "")

    def test_trigger_hook_rejects_int_hook_name(self):
        """Hook 名为整数时被拒绝。"""
        gw = self._make_gateway()
        with pytest.raises(TypeError, match="非空字符串"):
            gw._plugins_trigger_hook("target", 42)
