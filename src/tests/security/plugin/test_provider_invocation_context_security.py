"""插件 Provider 调用上下文的安全测试。

覆盖 Provider 派发时重绑目标而不放大父身份、身份不可伪造，
以及安全矩阵门禁与未加载 Provider 的可重试不可用错误。
"""
from __future__ import annotations

import pytest

from src.apps.plugin.core.invocation import (
    InvocationContextManager,
    create_invocation_context,
    get_current_invocation,
    trusted_plugin_invocation_identity,
)


def _parent_context():
    """构造可信的父调用上下文。"""
    return create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="workspace-consumer",
        capability="plugin.worker",
        callable_name="provision",
        actor_user_id=17,
        project_ids=("project-a",),
        request_id="provider-context-request",
    )


def _assert_provider_context(*, provider_id: str, callable_name: str) -> None:
    """断言当前上下文已重绑到指定 Provider 且身份未被放大。"""
    current = get_current_invocation()
    assert current is not None
    assert current.caller_plugin_id == "workspace-consumer"
    assert current.target_plugin_id == provider_id
    assert current.capability == "plugin.api"
    assert current.callable_name == callable_name
    identity = trusted_plugin_invocation_identity(provider_id)
    assert identity.caller_plugin_id == provider_id
    assert identity.final_user_id == 17
    assert identity.project_ids == ("project-a",)
    assert identity.invocation_id == "provider-context-request"
    # 伪造其他 Provider 身份必须被拒绝。
    with pytest.raises(PermissionError, match="目标不匹配"):
        trusted_plugin_invocation_identity("forged-provider")


def test_scm_provider_dispatch_rebinds_target_without_widening_parent_identity():
    """Provider 派发重绑目标插件，但不放大父身份，退出后上下文还原。"""
    from src.apps.plugin.ports.scm import ScmProviderDefinition, ScmProviderRegistry

    registry = ScmProviderRegistry()

    def handler(payload, caller):
        """校验 Provider 上下文并回传载荷。"""
        _assert_provider_context(
            provider_id="scm-provider",
            callable_name="scm.provider.repository.create",
        )
        assert caller == "workspace-consumer"
        return payload

    registry.register(
        ScmProviderDefinition(
            provider_id="scm-provider",
            operations={"repository.create": handler},
        )
    )
    parent = _parent_context()
    with InvocationContextManager(parent):
        assert registry.call(
            caller_plugin_id="workspace-consumer",
            operation="repository.create",
            payload={"repository_name": "demo"},
        ) == {"repository_name": "demo"}
        assert get_current_invocation() is parent


def test_scm_provider_identity_is_a_release_security_matrix_gate():
    """Provider 可信身份是发布安全矩阵的必检项。"""
    from scripts.generate_security_matrix import security_matrix

    assert "plugin_scm.trusted_provider_identity" in {
        str(item["id"]) for item in security_matrix()
    }


@pytest.mark.parametrize("provider_id", ["", "unloaded-scm"])
def test_scm_provider_selection_reports_recoverable_unavailability(provider_id: str) -> None:
    """未配置或未加载 SCM 时，调用方可以按暂时不可用重试。"""
    from src.apps.plugin.ports.scm import ScmProviderRegistry
    from src.plugin_sdk.errors import PluginUnavailableError

    registry = ScmProviderRegistry(default_provider_id=provider_id)
    with pytest.raises(PluginUnavailableError) as result:
        registry.call(caller_plugin_id="workspace-consumer", operation="repository.create", payload={})
    assert result.value.retryable
