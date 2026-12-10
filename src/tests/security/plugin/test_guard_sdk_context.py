import pytest

from src.apps.core.guard.contracts import ActorKind, ExecuteContext, GuardActor
from src.apps.core.guard.registry import build_registry
from src.apps.plugin.core.sandbox import enter_plugin_context, exit_plugin_context
from src.apps.plugin.core.sdk_adapter import PluginServiceAdapter
from src.apps.plugin.guard_registration import register_plugin_guard, unregister_plugin_guard
from src.plugin_sdk import PluginService, guard
from src.plugin_sdk.runtime import bind_context, get_actor_user_id, get_context, get_plugin


def test_guard_executor_uses_registered_plugin_context_and_original_user(tmp_path):
    class Adapter(PluginServiceAdapter):
        sdk_service = PluginService("guard-probe")
        sdk_manifest = {"api_version": 2}

    plugin = Adapter()
    manifest = {
        "api_version": 2,
        "guard": {
            "kinds": [{
                "id": "check",
                "label": {"zh-CN": "校验"},
                "payload_schema": "check.json",
                "base_risk": "high",
                "scope_kind": "system",
            }],
        },
    }
    (tmp_path / "check.json").write_text('{"type": "object", "additionalProperties": false}')
    token = enter_plugin_context("guard-probe", [], str(tmp_path), False)
    try:
        @guard.summary("check")
        def summarize(payload):
            return "校验"

        @guard.executor("check")
        def execute(context):
            return guard.ExecuteResult(
                ok=True,
                status="succeeded",
                detail={
                    "sdk_owner": get_context().plugin_id,
                    "plugin_owner": get_plugin().plugin_id,
                    "actor": get_actor_user_id(),
                    "approver": context.approved_by[0],
                },
            )
    finally:
        exit_plugin_context(token)

    registry = build_registry([])
    try:
        with pytest.raises(ValueError, match="插件实例与注册主体不匹配"):
            register_plugin_guard(
                "another-plugin", manifest, plugin_dir=str(tmp_path),
                permissions=(), sandbox_disabled=False, registry=registry, plugin=plugin,
            )
        register_plugin_guard(
            "guard-probe", manifest, plugin_dir=str(tmp_path),
            permissions=(), sandbox_disabled=False, registry=registry, plugin=plugin,
        )
        kind = registry.get_kind("plugin:guard-probe/check")
        context = ExecuteContext(
            guard_id="guard-1",
            revision=1,
            kind_id=kind.id,
            payload={},
            payload_hash="a" * 64,
            actor=GuardActor(kind=ActorKind.USER, user_id=7),
            approved_by=(19,),
            idempotency_key="guard-1:1",
        )
        handlers = registry.handlers_for(kind)
        with bind_context(object()) as caller_context:
            result = handlers.execute(context)
            assert get_context() is caller_context
        assert result.ok
        assert result.detail == {
            "sdk_owner": "guard-probe", "plugin_owner": "guard-probe",
            "actor": 7, "approver": 19,
        }
    finally:
        unregister_plugin_guard("guard-probe", registry=registry)
