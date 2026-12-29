"""工作区绑定 SSE 流的宿主守卫测试：不依赖真实 Redis、数据库或生产运行时。"""
from types import SimpleNamespace
from uuid import uuid4
import pytest


@pytest.mark.parametrize("pin_ticket", [False, True], ids=["legacy-ticket", "pinned-ticket"])
@pytest.mark.parametrize("local_template", ["projects/{}/telemetry", "jobs/{}/all"])
def test_workspace_bound_stream_rechecks_lease_and_actor_on_each_batch(monkeypatch, local_template, pin_ticket):
    """工作区绑定流在每批数据前复查租约与调用者身份。"""
    from django.http import StreamingHttpResponse
    from django.test import RequestFactory
    import django_eventstream
    from src.apps.plugin import realtime_stream as views
    from src.apps.plugin.core import realtime_stream_adapter as adapter

    local = local_template.format(uuid4())
    binding = {"workspace_id": str(uuid4()), "lease_id": str(uuid4()), "fencing_epoch": 2, "placement_version": 1}
    state = {"lease": True, "acl": True}
    seen = []
    # Exercise both real declaration paths, including an old ticket without a fingerprint.
    from pathlib import Path
    import yaml
    from src.apps.plugin import startup
    monkeypatch.setattr(startup, "_plugins_loaded", False)  # isolated adapter fixture; real startup exercised in PG integration
    from src.apps.plugin.core.manager import plugin_manager
    from src.apps.plugin.core import realtime_stream_authorization as authority
    from src.apps.plugin.core.realtime_stream_policy import compile_effective_stream_policies
    from src.apps.plugin.core.invocation import get_current_invocation
    registry = plugin_manager.registry
    manifest = yaml.safe_load((Path(__file__).resolve().parents[2] / "plugins/training/training-core/plugin.yaml").read_text())
    names = {rule["api"] for rule in manifest["stream_authorization"]}
    manifest["plugin_apis"] = [{"name": name} for name in names]
    permissions = ["plugin.realtime.publish", "plugin.api", "plugin.api:training-workspace.workspace.quota.snapshot"]
    pinned = compile_effective_stream_policies("training-core", manifest, effective_permissions=frozenset(permissions),
                                              registered_api_names=frozenset(names))
    ctx = SimpleNamespace(manifest=manifest, permissions=permissions)
    monkeypatch.setattr(registry, "get_context", lambda owner: ctx if owner == "training-core" else None)
    monkeypatch.setattr(registry, "get_stream_authorization", lambda owner: pinned if owner == "training-core" else None)
    monkeypatch.setattr(registry, "get_all_plugin_apis", lambda: {"training-core": {name: {} for name in names}})
    monkeypatch.setattr(authority, "runtime_stream_lease_active",
                        lambda value, *, owner_plugin_id: value == binding and owner_plugin_id == "training-workspace" and state["lease"])
    def authorize(caller, target, api, **kwargs):
        """授权替身：校验调用方/目标/执行者并记录调用。"""
        invocation = get_current_invocation()
        assert (caller, target, invocation.actor_user_id) == ("system", "training-core", 7)
        seen.append((invocation.actor_user_id, api, kwargs))
        return {"allowed": state["acl"]}
    monkeypatch.setattr(registry, "call_plugin_api", authorize)
    monkeypatch.setattr(views.RealtimeStreamPortAdapter, "_registered", lambda self, value: value == "plugin/training-core/" + local)
    payload = {"plugin_id": "training-core", "stream_id": "plugin/training-core/" + local, "user_id": 7, "workspace_binding": binding}
    if pin_ticket:
        payload["stream_policy_fingerprint"] = authority.declared_stream_policy_fingerprint(pinned.resolve(local, has_binding=True))
    monkeypatch.setattr(views, "consume_ws_ticket", lambda *a, **k: payload)
    monkeypatch.setattr(django_eventstream.views, "events", lambda req, **kwargs: StreamingHttpResponse([b"first", b"secret after revoke", b"last"]))
    request = RequestFactory().get("/fixture", {"ws_ticket": "unused"})
    view = views.PluginStreamSSEView()
    response = view.get(request, "training-core", local)
    assert response.status_code == 200
    chunks = iter(response.streaming_content)
    assert next(chunks) == b"first"
    state["lease"] = False
    assert list(chunks) == []
    assert view.get(request, "training-core", local).status_code == 403
    state["lease"] = True
    state["acl"] = False
    assert view.get(request, "training-core", local).status_code == 403
    assert seen and all(row[0] == 7 for row in seen)
    state["acl"] = True
    # A missing declaration cannot be mistaken for an ordinary bound stream.
    monkeypatch.setattr(registry, "get_stream_authorization", lambda owner: None)
    assert view.get(request, "training-core", local).status_code == 403


def test_workspace_binding_checks_exact_active_fence_and_expiry(monkeypatch):
    """工作区绑定校验精确的活跃围栏与过期条件。"""
    from src.apps.core.runtime_control.models import RuntimeLease
    from src.apps.plugin.core.realtime_stream_authorization import runtime_stream_lease_active
    def workspace_stream_lease_active(binding):
        """以 training-workspace 归属检查绑定租约是否活跃。"""
        return runtime_stream_lease_active(binding, owner_plugin_id="training-workspace")
    from uuid import UUID
    workspace, lease = str(uuid4()), str(uuid4())
    value = {"workspace_id": workspace, "lease_id": lease, "fencing_epoch": 8, "placement_version": 4}
    captured = []
    monkeypatch.setattr(RuntimeLease.objects, "filter", lambda **kw: captured.append(kw) or SimpleNamespace(exists=lambda: True))
    assert workspace_stream_lease_active(value)
    assert captured[0]["pk"] == UUID(lease)
    assert captured[0]["resource_id"] == UUID(workspace)
    assert captured[0]["state"] == "active"
    assert captured[0]["placement__owner_plugin_id"] == "training-workspace"
    assert captured[0]["fencing_epoch"] == 8 and captured[0]["placement_version"] == 4
    assert captured[0]["placement__is_current"] is True and "expires_at__gt" in captured[0]
    assert not workspace_stream_lease_active(dict(value, fencing_epoch=True))
    assert not workspace_stream_lease_active(dict(value, lease_id="bad"))
    assert not workspace_stream_lease_active(dict(value, project_id="forged"))
