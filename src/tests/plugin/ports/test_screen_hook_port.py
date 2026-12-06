"""数据大屏 Screen Hook 注册端口测试（screen.hook.register）。

覆盖 ``PluginCapabilityGateway`` 中性端口的权限门（screen.hook 通用权限 +
按类型细粒度权限）、未知类型拒绝、注册表写入，以及 SDK
``PluginContext.register_screen_hook`` 的委托约定。
"""

from __future__ import annotations

import pytest

from src.apps.plugin.base import PluginContext as LegacyPluginContext
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.screen.hooks.registry import ScreenHookRegistry
from src.plugin_sdk.context import PluginContext as SdkPluginContext


class _FakePlugin:
    def __init__(self, plugin_id: str, permissions: list):
        self.plugin_id = plugin_id
        self.context = LegacyPluginContext(
            plugin_id, None, None, permissions, "/tmp", sandbox_disabled=False
        )


def _gateway(permissions: list, plugin_id: str = "site_watch") -> PluginCapabilityGateway:
    return PluginCapabilityGateway(_FakePlugin(plugin_id, permissions), {})


GRANT_ALL = ["screen.hook", "screen.transform_data", "screen.inject_panel", "screen.inject_stat"]


@pytest.fixture(autouse=True)
def clean_registry():
    registry = ScreenHookRegistry()
    registry.clear()
    yield
    registry.clear()


def test_granted_permissions_register_transform_data_hook():
    transform = lambda data: {**data, "top": {**data.get("top", {}), "monitor_site_count": 1}}
    result = _gateway(GRANT_ALL).call("screen.hook.register", "transform_data", transform)
    assert result == {"plugin_id": "site_watch", "hook_type": "transform_data"}
    hooks = ScreenHookRegistry().get_hooks_by_type("transform_data")
    assert len(hooks) == 1
    assert hooks[0]["plugin_id"] == "site_watch"
    # transform_data 配置本身是 callable，processor 直接以 config(data) 调用
    assert hooks[0]["config"]({"top": {}})["top"]["monitor_site_count"] == 1


def test_register_inject_stat_requires_fine_grained_permission():
    gateway = _gateway(["screen.hook"])
    config = {"action": "add", "id": "sitewatch.sites", "label": "监控站点"}
    with pytest.raises(PermissionError):
        gateway.call("screen.hook.register", "inject_stat", config)


def test_register_transform_data_requires_base_screen_hook():
    gateway = _gateway(["screen.transform_data"])
    with pytest.raises(PermissionError):
        gateway.call("screen.hook.register", "transform_data", lambda d: d)


def test_register_rejects_unknown_hook_type():
    gateway = _gateway(GRANT_ALL)
    with pytest.raises(ValueError):
        gateway.call("screen.hook.register", "teleport_panel", {})


def test_unloading_plugin_unregisters_its_hooks():
    _gateway(GRANT_ALL).call(
        "screen.hook.register", "transform_data", lambda d: d
    )
    ScreenHookRegistry().unregister_plugin("site_watch")
    assert ScreenHookRegistry().get_hooks_by_type("transform_data") == []


class _RecordingGateway:
    def __init__(self):
        self.calls: list[tuple] = []
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call(self, operation, *args, **kwargs):
        self.calls.append((operation, args, kwargs))
        return None

    @property
    def permissions(self):
        return ("screen.hook", "screen.transform_data")


def test_sdk_context_delegates_screen_hook_registration_to_gateway():
    gateway = _RecordingGateway()
    sdk_context = SdkPluginContext("site_watch", gateway)
    transform = lambda data: data
    sdk_context.register_screen_hook("transform_data", transform)
    assert gateway.calls == [("screen.hook.register", ("transform_data", transform), {})]
