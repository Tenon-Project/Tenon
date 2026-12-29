"""跨插件调用委托凭证的安全测试。

覆盖委托凭证的篡改、过期与 API 绑定校验，注册表在委托调用时以凭证绑定
身份而非载荷自报值，以及只有可信调用链才能签发凭证。
"""
from __future__ import annotations

import time

import pytest

from src.apps.plugin.core.invocation import (
    InvocationContextManager,
    create_invocation_context,
    get_current_invocation,
)
from src.apps.plugin.core.invocation_delegation import (
    InvocationDelegationCodec,
    default_invocation_delegation_signing_key,
)
from src.apps.plugin.core.registry import PluginRegistry
from src.apps.plugin.ports.invocation_delegation import InvocationDelegationIssueRequest


pytestmark = pytest.mark.unit


def _request(*, expires_at: int = 1300) -> InvocationDelegationIssueRequest:
    """构造一次委托签发请求，可指定过期时间。"""
    return InvocationDelegationIssueRequest(
        issuer_plugin_id="authoritative-core",
        caller_plugin_id="scheduler",
        target_plugin_id="runner",
        api_name="dispatch.v3",
        final_user_id=41,
        project_ids=("project-a",),
        purpose="dispatch:abc",
        expires_at=expires_at,
    )


def test_invocation_delegation_rejects_tampering_expiry_and_wrong_api_binding() -> None:
    """凭证被篡改、过期或 API 绑定不符时一律拒绝。"""
    codec = InvocationDelegationCodec(b"x" * 32, clock=lambda: 1000)
    lease = codec.issue(_request())

    binding = codec.validate(
        lease.reference,
        caller_plugin_id="scheduler",
        target_plugin_id="runner",
        api_name="dispatch.v3",
        expected_purpose="dispatch:abc",
    )
    assert binding["final_user_id"] == 41
    assert binding["project_ids"] == ("project-a",)

    # API 名称与签发时不一致即拒绝。
    with pytest.raises(PermissionError, match="binding_mismatch"):
        codec.validate(
            lease.reference,
            caller_plugin_id="scheduler",
            target_plugin_id="runner",
            api_name="cancel.v3",
            expected_purpose="dispatch:abc",
        )
    with pytest.raises(PermissionError, match="invalid"):
        codec.validate(
            lease.reference[:-1] + ("A" if lease.reference[-1] != "A" else "B"),
            caller_plugin_id="scheduler",
            target_plugin_id="runner",
            api_name="dispatch.v3",
            expected_purpose="dispatch:abc",
        )
    # 时钟越过过期时间后校验失败。
    expired = InvocationDelegationCodec(b"x" * 32, clock=lambda: 1300)
    with pytest.raises(PermissionError, match="expired"):
        expired.validate(
            lease.reference,
            caller_plugin_id="scheduler",
            target_plugin_id="runner",
            api_name="dispatch.v3",
            expected_purpose="dispatch:abc",
        )


def test_registry_delegated_call_binds_actor_and_project_without_trusting_payload(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """委托调用按凭证绑定身份与项目，载荷自报的用户 id 不被采信。"""
    registry = PluginRegistry()
    seen: list[object] = []

    def handler(payload):
        """记录调用上下文与收到的载荷。"""
        seen.append((get_current_invocation(), payload))
        return {"ok": True}

    registry.register_plugin_api("runner", "dispatch.v3", handler)
    monkeypatch.setattr(registry, "_assert_cross_plugin_access", lambda *_args: None)
    monkeypatch.setattr(
        registry,
        "_invoke_plugin_callable_sync",
        lambda _target, callback, *args, **kwargs: callback(*args, **kwargs),
    )
    codec = InvocationDelegationCodec(default_invocation_delegation_signing_key())
    lease = codec.issue(_request(expires_at=int(time.time()) + 300))

    result = registry.call_plugin_api_delegated(
        "scheduler",
        "runner",
        "dispatch.v3",
        lease.reference,
        "dispatch:abc",
        {"actor_user_id": 999},
    )

    assert result == {"ok": True}
    invocation, payload = seen[0]
    assert invocation.actor_user_id == 41
    assert invocation.project_ids == ("project-a",)
    assert payload == {"actor_user_id": 999}


def test_registry_rejects_untrusted_cross_plugin_delegation_issuance(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """无信任链时不得签发跨插件委托；自身调用与可信父上下文放行。"""
    registry = PluginRegistry()
    monkeypatch.setattr(registry, "_assert_cross_plugin_access", lambda *_args: None)

    self_request = InvocationDelegationIssueRequest(
        issuer_plugin_id="workspace",
        caller_plugin_id="workspace",
        target_plugin_id="storage-core",
        api_name="storage.summary",
        final_user_id=41,
        project_ids=("project-a",),
        purpose="workspace-storage:summary:workspace-a",
        expires_at=int(time.time()) + 300,
    )
    assert registry.issue_plugin_api_delegation(
        "workspace",
        self_request,
    ).reference

    with pytest.raises(PermissionError, match="可信调用链"):
        registry.issue_plugin_api_delegation("authoritative-core", _request())

    trusted_parent = create_invocation_context(
        caller_plugin_id="scheduler",
        target_plugin_id="authoritative-core",
        capability="plugin.api",
        callable_name="dispatch.ensure",
        actor_user_id=41,
        project_ids=("project-a",),
    )
    with InvocationContextManager(trusted_parent):
        lease = registry.issue_plugin_api_delegation(
            "authoritative-core",
            _request(expires_at=int(time.time()) + 300),
        )
    assert lease.reference


def test_sdk_issues_invocation_delegation_inside_plugin_sandbox() -> None:
    """沙箱内插件可通过网关签发委托，权限由沙箱声明校验。"""
    from src.apps.plugin.core.sandbox import PluginSandbox
    from src.plugin_sdk.context import PluginContext
    from src.plugin_sdk.service import PluginService

    captured: list[tuple[str, object]] = []

    class Gateway:
        """网关替身：声明委托权限并记录调用。"""

        permissions = {"plugin.invocation.delegate"}
        plugin_dir = ""

        def call(self, operation, request):
            """记录操作与请求并原样返回。"""
            captured.append((operation, request))
            return request

    service = PluginService("workspace")
    context = PluginContext("workspace", Gateway())
    service.set_context(context)

    result = PluginSandbox().execute_safe(
        "workspace",
        lambda: service.host_issue_invocation_delegation(
            caller_plugin_id="workspace",
            target_plugin_id="storage-core",
            api_name="storage.summary",
            final_user_id=41,
            project_ids=("project-a",),
            purpose="workspace-storage:summary:workspace-a",
            expires_at=int(time.time()) + 300,
        ),
        permissions=["plugin.invocation.delegate"],
    )

    assert captured == [("invocation_delegation.issue", result)]
    assert result.caller_plugin_id == "workspace"
    assert result.project_ids == ("project-a",)
