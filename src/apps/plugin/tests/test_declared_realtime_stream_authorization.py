"""受声明保护的实时流的宿主授权校验测试：系统主体调用、租约绑定与票据撤销。"""
from types import SimpleNamespace
from unittest.mock import Mock

import pytest
from django.http import StreamingHttpResponse

from src.apps.plugin.core.invocation import get_current_invocation
from src.apps.plugin.core.realtime_stream_policy import (
    compile_effective_stream_policies, StreamPolicyError,
)
from src.apps.plugin.core.realtime_stream_authorization import (
    authorize_declared_stream, current_declared_stream_match,
)

PLUGIN = "sample-realtime"
OWNER = "sample-runtime"
API = "sample.read.allowed"
ID = "123e4567-e89b-12d3-a456-426614174000"
PATH = f"items/{ID}/events"

@pytest.fixture
def declared_registry(monkeypatch):
    """预置含流授权声明的插件注册表与上下文，返回 (registry, ctx)。"""
    from src.apps.plugin import startup
    from src.apps.plugin.core.manager import plugin_manager
    monkeypatch.setattr(startup, "_plugins_loaded", False)
    registry = plugin_manager.registry
    manifest = {
        "plugin_apis": [{"name": API}],
        "stream_authorization": [{"path": "items/<uuid:item_id>/events", "api": API,
                                  "binding": "optional", "lease_owner": OWNER}],
    }
    permissions = ["plugin.realtime.publish", "plugin.api", f"plugin.api:{OWNER}.scope.read"]
    ctx = SimpleNamespace(manifest=manifest, permissions=permissions)
    pinned = compile_effective_stream_policies(PLUGIN, manifest, effective_permissions=frozenset(permissions),
                                               registered_api_names=frozenset({API}))
    monkeypatch.setattr(registry, "get_stream_authorization", lambda owner: pinned if owner == PLUGIN else None)
    monkeypatch.setattr(registry, "get_context", lambda owner: ctx if owner == PLUGIN else None)
    monkeypatch.setattr(registry, "get_plugin_api_names", lambda owner: frozenset({API}) if owner == PLUGIN else frozenset())
    return registry, ctx


def test_actual_declared_authorizer_uses_system_actor_and_exact_route(declared_registry, monkeypatch):
    """验证实际授权方以 system 调用者身份执行，且路径或权限变化即拒绝。"""
    registry, ctx = declared_registry
    seen = []
    def authorize(caller, target, api, **kwargs):
        """桩函数：记录授权调用参数并以 system 身份返回放行。"""
        invocation = get_current_invocation()
        seen.append((caller, target, api, invocation.actor_user_id, kwargs))
        return {"allowed": True}
    monkeypatch.setattr(registry, "call_plugin_api", authorize)
    match = current_declared_stream_match(PLUGIN, PATH)
    assert authorize_declared_stream(match, PATH, 19)
    assert seen == [("system", PLUGIN, API, 19, {"item_id": ID})]
    assert not authorize_declared_stream(match, "items/other/events", 19)
    assert not authorize_declared_stream(match, PATH, True)
    ctx.permissions.remove("plugin.api")
    assert not authorize_declared_stream(match, PATH, 19)
    assert len(seen) == 1


@pytest.mark.parametrize("invalid", [1, "true", None])
def test_declared_stream_requires_boolean_grant(declared_registry, monkeypatch, invalid):
    """授权结果非布尔值（整数/字符串/None）时一律拒绝。"""
    registry, _ = declared_registry
    monkeypatch.setattr(registry, "call_plugin_api", Mock(return_value={"allowed": invalid}))
    assert not authorize_declared_stream(current_declared_stream_match(PLUGIN, PATH), PATH, 19)


def test_bound_stream_checks_exact_owner_and_rechecks_revocation(declared_registry, monkeypatch):
    """验证绑定流逐批重核租约有效性，租约失效后授权立即停止。"""
    registry, _ = declared_registry
    authorize = Mock(return_value={"allowed": True})
    monkeypatch.setattr(registry, "call_plugin_api", authorize)
    from src.apps.plugin.core import realtime_stream_authorization as authority
    lease = Mock(side_effect=[True, False])
    monkeypatch.setattr(authority, "runtime_stream_lease_active", lease)
    match = current_declared_stream_match(PLUGIN, PATH, has_binding=True)
    binding = {"workspace_id": ID, "lease_id": ID, "fencing_epoch": 1, "placement_version": 1}
    assert authorize_declared_stream(match, PATH, 19, has_binding=True, binding=binding)
    assert not authorize_declared_stream(match, PATH, 19, has_binding=True, binding=binding)
    assert lease.call_args.kwargs == {"owner_plugin_id": OWNER}
    authorize.assert_called_once()


def test_missing_handler_or_modified_manifest_cannot_use_pinned_policy(declared_registry, monkeypatch):
    """验证 handler 缺失或清单被改动后，钉住的旧策略不可再用。"""
    registry, ctx = declared_registry
    match = current_declared_stream_match(PLUGIN, PATH)
    monkeypatch.setattr(registry, "get_plugin_api_names", lambda owner: frozenset())
    with pytest.raises(StreamPolicyError):
        current_declared_stream_match(PLUGIN, PATH)
    assert not authorize_declared_stream(match, PATH, 19)
    monkeypatch.setattr(registry, "get_plugin_api_names", lambda owner: frozenset({API}))
    ctx.manifest["stream_authorization"].clear()
    with pytest.raises(StreamPolicyError):
        current_declared_stream_match(PLUGIN, PATH)
    assert not authorize_declared_stream(match, PATH, 19)


def test_declared_sse_real_ticket_revocation_and_metadata_rejected(declared_registry, monkeypatch):
    """验证 SSE 真实票据闭环：元数据请求与异路径拒绝、重放与权限撤销后失效。"""
    from urllib.parse import urlsplit, parse_qs
    from django.test import RequestFactory
    from src.apps.plugin.ports.command import ActorContext
    from src.apps.plugin.ports.realtime import StreamSpec, StreamAccessDenied
    from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
    from src.apps.plugin.realtime_stream import PluginStreamSSEView
    import django_eventstream.views

    registry, ctx = declared_registry
    monkeypatch.setattr(registry, "call_plugin_api", lambda *args, **kwargs: {"allowed": True})
    monkeypatch.setattr(django_eventstream.views, "events",
                        lambda *_args, **_kwargs: StreamingHttpResponse([b"first", b"second"]))
    stream_id = f"plugin/{PLUGIN}/{PATH}"
    adapter = RealtimeStreamPortAdapter()
    actor = ActorContext(user_id=19)
    adapter.open_stream(PLUGIN, StreamSpec(stream_id, actor, transport="sse", shared=True))
    view = PluginStreamSSEView.as_view()
    try:
        def ticket():
            """为当前 actor 签发一次订阅票据。"""
            return adapter.issue_subscription_ticket(PLUGIN, stream_id, actor)
        def request(subscription, *, meta=False, path=PATH):
            """用票据构造 SSE 订阅请求并调用视图，可选元数据或异路径。"""
            url = urlsplit(subscription.url)
            args = {"ws_ticket": parse_qs(url.query)["ws_ticket"][0]}
            if meta:
                args["es-meta"] = "1"
            return view(RequestFactory().get(f"/api/plugins/{PLUGIN}/streams/{path}/sse", args),
                        plugin_id=PLUGIN, stream_id_local=path)
        assert request(ticket(), meta=True).status_code == 403
        assert request(ticket(), path="items/other/events").status_code == 403
        valid = ticket()
        response = request(valid)
        assert response.status_code == 200
        assert request(valid).status_code == 403
        iterator = iter(response.streaming_content)
        assert next(iterator) == b"first"
        stale_ticket = ticket()
        ctx.permissions.remove("plugin.api")
        assert list(iterator) == []
        assert request(stale_ticket).status_code == 403
        with pytest.raises(StreamAccessDenied):
            ticket()
    finally:
        adapter.close_stream(PLUGIN, stream_id)


def test_bound_ticket_requires_actual_owner_actor_and_sse(declared_registry, monkeypatch):
    """验证绑定票据签发的调用方、最终用户与传输类型必须与声明完全一致。"""
    from src.apps.plugin.core import realtime_stream_authorization as authority
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    monkeypatch.setattr(authority, "runtime_stream_lease_active", lambda *_args, **_kwargs: True)
    binding = {"workspace_id": ID, "lease_id": ID, "fencing_epoch": 1, "placement_version": 1}
    for caller, actor, transport in (("other-plugin", 19, "sse"), (OWNER, 20, "sse"), (OWNER,19,"ws")):
        context = create_invocation_context(caller_plugin_id=caller, target_plugin_id=PLUGIN,
            capability="plugin.api", callable_name="sample.issue", actor_user_id=actor)
        with InvocationContextManager(context), pytest.raises(StreamPolicyError):
            authority.declared_stream_ticket_claims(PLUGIN, PATH, transport, 19, binding)
    valid = create_invocation_context(caller_plugin_id=OWNER, target_plugin_id=PLUGIN,
            capability="plugin.api", callable_name="sample.issue", actor_user_id=19)
    with InvocationContextManager(valid):
        claims = authority.declared_stream_ticket_claims(PLUGIN, PATH, "sse", 19, binding)
    assert len(claims["stream_policy_fingerprint"]) == 64
    assert claims["stream_policy_fingerprint"] == authority.declared_stream_policy_fingerprint(
        current_declared_stream_match(PLUGIN, PATH, has_binding=True))

def test_after_startup_unloaded_context_cannot_downgrade_protected_stream(declared_registry, monkeypatch):
    """验证启动后上下文缺失时受保护流不得降级为普通流。"""
    from src.apps.plugin import startup
    registry, _ = declared_registry
    match = current_declared_stream_match(PLUGIN, PATH)
    assert match is not None
    monkeypatch.setattr(startup, "_plugins_loaded", True)
    monkeypatch.setattr(registry, "get_context", lambda owner: None)
    monkeypatch.setattr(registry, "get_stream_authorization", lambda owner: None)
    with pytest.raises(StreamPolicyError, match="context not loaded"):
        current_declared_stream_match(PLUGIN, PATH)
    assert not authorize_declared_stream(match, PATH, 19)


@pytest.mark.django_db
def test_after_startup_explicit_empty_policy_retains_ordinary_stream(declared_registry, monkeypatch):
    """验证显式空策略（未声明受保护流）时普通流不受影响。"""
    from src.apps.plugin.models import Plugin
    Plugin.objects.create(name=PLUGIN, version="1", status="enabled")
    from src.apps.plugin import startup
    registry, ctx = declared_registry
    ctx.manifest = {}
    pinned = compile_effective_stream_policies(PLUGIN, ctx.manifest,
                                               effective_permissions=frozenset(ctx.permissions),
                                               registered_api_names=frozenset())
    monkeypatch.setattr(startup, "_plugins_loaded", True)
    monkeypatch.setattr(registry, "get_stream_authorization", lambda owner: pinned if owner == PLUGIN else None)
    assert current_declared_stream_match(PLUGIN, "ordinary/path") is None


@pytest.mark.django_db(transaction=True)
def test_bound_ticket_adapter_uses_live_database_lease_and_exact_invocation(declared_registry, monkeypatch):
    """验证绑定票据适配器使用真实数据库租约与精确调用身份，过期或撤销即拒绝。"""
    from uuid import uuid4
    from urllib.parse import parse_qs, urlsplit
    from django.utils import timezone
    from src.apps.core.runtime_control.tests.test_runtime_contracts import _create_placement, _create_lease
    from src.apps.plugin.core import realtime_stream_authorization as authority
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.realtime_stream_adapter import RealtimeStreamPortAdapter
    from src.apps.plugin.ports.command import ActorContext
    from src.apps.plugin.ports.realtime import StreamSpec, StreamAccessDenied
    from src.util.ticketUtils import peek_ticket

    registry, _ = declared_registry
    placement = _create_placement(resource_id=uuid4(), version=3)
    placement.owner_plugin_id = OWNER
    placement.save(update_fields=["owner_plugin_id"])
    lease = _create_lease(placement=placement, epoch=7)
    binding = {"workspace_id": str(placement.resource_id), "lease_id": str(lease.id),
               "fencing_epoch": 7, "placement_version": 3}
    assert authority.runtime_stream_lease_active(binding, owner_plugin_id=OWNER)
    assert not authority.runtime_stream_lease_active(binding, owner_plugin_id="foreign-owner")
    assert not authority.runtime_stream_lease_active({**binding, "fencing_epoch": 8}, owner_plugin_id=OWNER)
    assert not authority.runtime_stream_lease_active({**binding, "placement_version": 4}, owner_plugin_id=OWNER)
    assert not authority.runtime_stream_lease_active({**binding, "workspace_id": str(uuid4())}, owner_plugin_id=OWNER)
    observed = []
    def authorize(caller, target, api, **kwargs):
        """桩函数：记录授权调用参数并返回放行。"""
        invocation = get_current_invocation()
        observed.append((caller, target, api, invocation.actor_user_id, kwargs))
        return {"allowed": True}
    monkeypatch.setattr(registry, "call_plugin_api", authorize)
    adapter = RealtimeStreamPortAdapter()
    actor = ActorContext(user_id=19)
    stream = f"plugin/{PLUGIN}/{PATH}"
    adapter.open_stream(PLUGIN, StreamSpec(stream, actor, transport="sse", shared=True))
    def issue():
        """以当前调用上下文签发绑定票据。"""
        return adapter.issue_subscription_ticket(PLUGIN, stream, actor, workspace_binding=binding)
    def invoke(caller=OWNER, user_id=19):
        """构造指定调用方与最终用户的调用上下文管理器。"""
        return InvocationContextManager(create_invocation_context(caller_plugin_id=caller, target_plugin_id=PLUGIN,
            capability="plugin.api", callable_name="sample.issue", actor_user_id=user_id))
    try:
        with pytest.raises(StreamAccessDenied):
            issue()
        with invoke("foreign-owner"), pytest.raises(StreamAccessDenied):
            issue()
        with invoke(user_id=20), pytest.raises(StreamAccessDenied):
            issue()
        with invoke():
            valid = issue()
        claims = peek_ticket("ws", parse_qs(urlsplit(valid.url).query)["ws_ticket"][0])
        assert claims["workspace_binding"] == binding
        assert claims["stream_policy_fingerprint"]
        match = current_declared_stream_match(PLUGIN, PATH, has_binding=True)
        assert authorize_declared_stream(match, PATH, 19, has_binding=True, binding=binding)
        assert observed == [("system", PLUGIN, API, 19, {"item_id": ID})]
        lease.expires_at = timezone.now()
        lease.save(update_fields=["expires_at"])
        assert not authorize_declared_stream(match, PATH, 19, has_binding=True, binding=binding)
        with invoke(), pytest.raises(StreamAccessDenied):
            issue()
        # 即使租约仍然有效，也不能绕过缺失的声明。
        monkeypatch.setattr(registry, "get_stream_authorization", lambda _owner: None)
        with invoke(), pytest.raises(StreamAccessDenied):
            issue()
    finally:
        adapter.close_stream(PLUGIN, stream)
