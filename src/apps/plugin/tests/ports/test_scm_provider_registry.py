from __future__ import annotations

from types import SimpleNamespace

import pytest


def _gateway(plugin_id, permissions):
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
    from src.apps.plugin.core.sdk_adapter import build_sdk_plugin_class
    from src.apps.plugin.ports.scm import default_scm_provider_registry
    from src.plugin_sdk import PluginService
    from src.plugin_sdk.context import PluginContext
    from src.plugin_sdk.runtime import bind_context, get_context, get_plugin

    class ProviderService(PluginService):
        plugin_id = "provider-a"

        @staticmethod
        def create_repository(payload, caller):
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
    gateway = _gateway("provider-a", {"scm.provider.register"})
    with pytest.raises(PermissionError, match="identity"):
        gateway.call(
            "scm.provider.register",
            {"provider_id": "provider-b", "operations": {}},
        )


def test_public_sdk_context_exposes_neutral_scm_methods():
    from src.plugin_sdk.context import PluginContext
    from src.plugin_sdk.service import PluginService

    calls = []

    class Gateway:
        # PluginContext 直接读取 gateway.plugin_dir；替身须与真实网关契约一致。
        plugin_dir = "/tmp/plugin-under-test"
        permissions = {"scm.provider.use"}

        def has_permission(self, permission):
            return permission in self.permissions

        def call(self, operation, *args):
            calls.append((operation, args))
            return {"ok": True}

    service = PluginService("consumer-plugin")
    service.set_context(PluginContext("consumer-plugin", Gateway()))

    assert service.host_call_scm_provider("repository.create", {"name": "demo"}) == {"ok": True}
    assert calls == [("scm.provider.call", ("repository.create", {"name": "demo"}))]
