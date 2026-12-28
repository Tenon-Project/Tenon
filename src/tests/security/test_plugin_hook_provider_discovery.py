"""插件 Hook 提供方发现测试：依赖关系、启用状态与调用方权限共同生效。"""

from types import SimpleNamespace

import pytest

from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.models import Plugin


@pytest.mark.django_db
def test_hook_provider_discovery_respects_approval_dependency_and_enabled_state(monkeypatch):
    """只返回已启用、已获授权且声明了依赖关系的 Hook 提供方。"""
    registry = PluginRegistry()
    ids = ("caller-demo", "allowed-demo", "unrelated-demo", "unapproved-demo", "disabled-demo")
    for plugin_id in ids:
        Plugin.objects.create(name=plugin_id, status="disabled" if plugin_id == "disabled-demo" else "enabled")
    monkeypatch.setattr(registry, "_plugins", {key: object() for key in ids})
    monkeypatch.setattr(registry, "_plugin_hooks", {key: {"sample.read": {"handler": lambda: None}} for key in ids[1:]})
    monkeypatch.setattr(registry, "_plugin_dependencies", {key: [{"id": "caller-demo"}] for key in ("allowed-demo", "unapproved-demo", "disabled-demo")})
    approved = {"plugin.hook", "plugin.hook:caller-demo.sample.read"}
    monkeypatch.setattr(registry, "_plugin_contexts", {key: SimpleNamespace(has_permission=lambda permission, grants=(approved if key != "unapproved-demo" else {"plugin.hook"}): permission in grants) for key in ids})
    assert registry.list_hook_providers("caller-demo", "sample.read") == ("allowed-demo",)
    registry._plugin_contexts["caller-demo"] = SimpleNamespace(has_permission=lambda permission: False)
    assert registry.list_hook_providers("caller-demo", "sample.read") == ()
