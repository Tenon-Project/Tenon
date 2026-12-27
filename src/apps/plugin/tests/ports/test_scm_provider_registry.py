"""针对 SCM 提供者注册表与宿主网关的安全契约测试。"""
from __future__ import annotations

from types import SimpleNamespace

import pytest


def _gateway(plugin_id, permissions):
    """构造绑定指定权限的能力网关替身，用于驱动 SCM 提供者注册与调用。

    Args:
        plugin_id: 插件标识。
        permissions: 已声明权限集合。

    Returns:
        PluginCapabilityGateway 实例。
    """
    from types import SimpleNamespace

    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    permission_set = set(permissions)
    context = SimpleNamespace(
        permissions=permission_set,
        capability_set=__import__("src.apps.plugin.core.capabilities", fromlist=["build_runtime_capability_set"]).build_runtime_capability_set(plugin_id, {}, tuple(permission_set)),
        workers=SimpleNamespace(),
        has_permission=lambda permission: permission in permission_set,
    )
    plugin = SimpleNamespace(plugin_id=plugin_id, context=context, plugin_dir=".")
    plugin.bind_external_handler = lambda handler: handler
    return PluginCapabilityGateway(plugin, {})


def test_registry_injects_trusted_caller_and_dispatches_neutral_operation():
    """注册表注入可信调用方标识并正确分派中性操作。"""
    from src.apps.plugin.ports.scm import ScmProviderDefinition, ScmProviderRegistry
    from src.plugin_sdk.errors import PluginUnavailableError

    seen = []
    registry = ScmProviderRegistry()
    registry.register(
        ScmProviderDefinition(
            provider_id="provider-a",
            operations={
                "repository.create": lambda payload, caller_plugin_id: seen.append(
                    (payload, caller_plugin_id)
                ) or {"repository_id": "repo-1"},
            },
        )
    )

    result = registry.call(
        caller_plugin_id="consumer-plugin",
        operation="repository.create",
        payload={"name": "demo"},
    )

    assert result == {"repository_id": "repo-1"}
    assert seen == [({"name": "demo"}, "consumer-plugin")]


def test_registry_rejects_ambiguous_default_provider_and_unknown_operation():
    """注册表拒绝歧义的默认提供者与未知操作。"""
    from src.apps.plugin.ports.scm import ScmProviderDefinition, ScmProviderRegistry
    from src.plugin_sdk.errors import PluginUnavailableError

    registry = ScmProviderRegistry()
    registry.register(ScmProviderDefinition(provider_id="provider-a", operations={}))
    registry.register(ScmProviderDefinition(provider_id="provider-b", operations={}))

    with pytest.raises(PluginUnavailableError, match="default SCM provider"):
        registry.call(
            caller_plugin_id="consumer-plugin",
            operation="repository.create",
            payload={},
        )

    selected = ScmProviderRegistry(default_provider_id="provider-a")
    selected.register(ScmProviderDefinition(provider_id="provider-a", operations={}))
    with pytest.raises(LookupError, match="operation"):
        selected.call(
            caller_plugin_id="consumer-plugin",
            operation="repository.create",
            payload={},
        )


def test_registry_rejects_provider_replacement_and_caller_claims():
    """注册表拒绝重复注册同一提供者，并拒绝调用方伪造 caller_plugin_id。"""
    from src.apps.plugin.ports.scm import ScmProviderDefinition, ScmProviderRegistry
    from src.plugin_sdk.errors import PluginUnavailableError

    registry = ScmProviderRegistry()
    provider = ScmProviderDefinition(provider_id="provider-a", operations={})
    registry.register(provider)
    with pytest.raises(ValueError, match="already registered"):
        registry.register(provider)
    with pytest.raises(ValueError, match="caller_plugin_id"):
        registry.call(
            caller_plugin_id="consumer-plugin",
            operation="repository.create",
            payload={"caller_plugin_id": "forged"},
        )


def test_host_gateway_registers_provider_for_consumer_and_unloads_cleanly():
    """宿主网关注册提供者供消费者调用，注销后干净地恢复不可用状态。"""
    from src.apps.plugin.ports.scm import default_scm_provider_registry
    from src.plugin_sdk.errors import PluginUnavailableError

    default_scm_provider_registry.unregister("provider-a")
    seen = []
    provider = _gateway("provider-a", {"scm.provider.register"})
    consumer = _gateway("consumer-plugin", {"scm.provider.use"})
    provider.call(
        "scm.provider.register",
        {
            "provider_id": "provider-a",
            "operations": {
                "credential.issue": lambda payload, caller: seen.append((payload, caller))
                or {"grant_id": "grant-1"},
            },
        },
    )
    try:
        assert consumer.call(
            "scm.provider.call",
            "credential.issue",
            {"resource_id": "resource-1"},
        ) == {"grant_id": "grant-1"}
        assert seen == [({"resource_id": "resource-1"}, "consumer-plugin")]
    finally:
        provider.call("scm.provider.unregister")

    with pytest.raises(PluginUnavailableError, match="default SCM provider"):
        consumer.call("scm.provider.call", "credential.issue", {})


def test_host_gateway_runs_provider_callback_in_provider_sdk_context():
    """宿主网关在提供者自身的 SDK 上下文中运行提供者回调。"""
    from src.apps.plugin.core.sdk_adapter import build_sdk_plugin_class
    from src.apps.plugin.ports.scm import default_scm_provider_registry
    from src.plugin_sdk import PluginService
    from src.plugin_sdk.context import PluginContext
    from src.plugin_sdk.runtime import bind_context, get_context, get_plugin

    class ProviderService(PluginService):
        """提供者侧服务替身，用于验证回调运行在提供者的 SDK 上下文中。"""

        plugin_id = "provider-a"

        @staticmethod
        def create_repository(payload, caller):
            """返回当前上下文、运行时插件标识及调用方信息以验证上下文绑定。"""
            context = get_context()
            return {
                "provider_context": context.plugin_id,
                "provider_runtime": get_plugin("provider-a").plugin_id,
                "has_data": context.data is not None,
                "caller": caller,
                "payload": payload,
            }

    permission_set = {"scm.provider.register"}
    service = ProviderService()
    adapter_class = build_sdk_plugin_class(
        "provider-a",
        SimpleNamespace(plugin=service),
        {"api_version": 2, "permissions": list(permission_set)},
    )
    adapter = adapter_class()
    adapter.set_context(SimpleNamespace(
        models=None,
        database=None,
        permissions=permission_set,
        capability_set=__import__("src.apps.plugin.core.capabilities", fromlist=["build_runtime_capability_set"]).build_runtime_capability_set("provider-a", {}, tuple(permission_set)),
        workers=SimpleNamespace(),
        has_permission=lambda permission: permission in permission_set,
    ))
    consumer = _gateway("consumer-plugin", {"scm.provider.use"})
    default_scm_provider_registry.unregister("provider-a")
    adapter._gateway.call(
        "scm.provider.register",
        {
            "provider_id": "provider-a",
            "operations": {"repository.create": service.create_repository},
        },
    )
    try:
        with bind_context(PluginContext("consumer-plugin", consumer)):
            result = consumer.call(
                "scm.provider.call",
                "repository.create",
                {"name": "demo"},
            )
    finally:
        adapter._gateway.call("scm.provider.unregister")

    assert result == {
        "provider_context": "provider-a",
        "provider_runtime": "provider-a",
        "has_data": True,
        "caller": "consumer-plugin",
        "payload": {"name": "demo"},
    }


def test_host_gateway_rejects_provider_registering_another_identity():
    """宿主网关拒绝提供者注册与其身份不一致的 provider_id。"""
    gateway = _gateway("provider-a", {"scm.provider.register"})
    with pytest.raises(PermissionError, match="identity"):
        gateway.call(
            "scm.provider.register",
            {"provider_id": "provider-b", "operations": {}},
        )


def test_public_sdk_context_exposes_neutral_scm_methods():
    """公开 SDK 上下文向服务暴露中性的 SCM 调用方法。"""
    from src.plugin_sdk.context import PluginContext
    from src.plugin_sdk.service import PluginService

    calls = []

    class Gateway:
        """供 PluginContext 依赖的网关替身，记录调用并返回固定结果。"""

        # PluginContext 直接读取 gateway.plugin_dir；替身须与真实网关契约一致。
        plugin_dir = "/tmp/plugin-under-test"
        permissions = {"scm.provider.use"}

        def has_permission(self, permission):
            """判断替身是否拥有指定权限。"""
            return permission in self.permissions

        def call(self, operation, *args):
            """记录一次网关调用并返回成功结果。"""
            calls.append((operation, args))
            return {"ok": True}

    service = PluginService("consumer-plugin")
    service.set_context(PluginContext("consumer-plugin", Gateway()))

    assert service.host_call_scm_provider("repository.create", {"name": "demo"}) == {"ok": True}
    assert calls == [("scm.provider.call", ("repository.create", {"name": "demo"}))]
