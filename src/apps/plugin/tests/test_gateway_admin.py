"""真实 JWT/Guard API 与数据库：策略完整载荷、版本、撤销及最小权限。"""
from __future__ import annotations

from uuid import uuid4

import pytest
from rest_framework.test import APIClient

from src.apps.core.guard.contracts import ConfirmStrength, Risk, RiskPolicy
from src.apps.core.guard.models import GuardPolicyOverride
from src.apps.core.guard.services.policy import policy_to_dict
from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup, UserGroupMembership
from src.apps.plugin.models import GatewayChange, GatewayPolicy, GatewayRoute, Plugin
from src.apps.plugin.ports.gateway import GatewayRegisterRouteCommand
from src.apps.plugin.services.gateway.routes import register_route
from src.apps.plugin.tests.test_gateway_routes import _setup_dynamic_service
from src.apps.user_manager.models import User
from src.util.jwtUtils import generate_access_token

BASE = "/api/plugins/gateway"
POLICY_KIND = "plugin.gateway.policy_write"
REVOKE_KIND = "plugin.gateway.route_revoke"
pytestmark = pytest.mark.django_db(transaction=True)


def _actor(*permissions):
    """真实权限组和 JWT；未声明权限的用户保留默认普通用户身份。"""
    name = "gwadm_" + uuid4().hex[:8]
    user = User.objects.create(userName=name, password="unused", passwordSalt=name, disable=False)
    if permissions:
        group = PermissionGroup.objects.create(key=name, name=name)
        for permission in permissions:
            GroupPermissionNode.objects.create(group=group, node=permission, value=True)
        UserGroupMembership.objects.create(user=user, group=group)
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION="Bearer " + generate_access_token(user.pk, name))
    return client, user


def _force_confirm(kind):
    """仅在测试库配置真实 click 确认策略以覆盖核销链路。"""
    GuardPolicyOverride.objects.create(kind_id=kind, risk=int(Risk.LOW),
        policy=policy_to_dict(RiskPolicy(outcome="confirm", confirm_strength=ConfirmStrength.CLICK)))


def _body(owner):
    return {
        "owner_plugin_id": owner, "service": "preview",
        "entry_rules": [{"kind": "subdomain", "binding": "apps_zone", "zone": "apps.example.test"}],
        "target_rules": [{"binding": "local_pool", "transport": "direct", "proof_kind": "grant",
                          "scheme": "http", "allowed_cidrs": ["127.0.0.1/32"], "ports": [18080]}],
        "allow_public": False, "enabled": True, "outage_mode": "deny", "grace_seconds": None,
        "idempotency_key": "create-" + uuid4().hex,
    }


def _plugin(owner):
    Plugin.objects.create(name=owner, version="1.0.0", api_version=2, status="enabled",
                          directory_name=owner, manifest={"id": owner, "gateway_services": [{
        "name": "preview", "mode": "dynamic", "protocols": ["http"], "access": "login",
        "entry": {"kind": "subdomain", "binding": "apps_zone"},
        "target": {"kind": "direct", "binding": "local_pool"},
    }]})


def _guard_payload(body, owner, policy_id=None):
    return {"operation": "patch" if policy_id else "create", "plugin_id": owner, "service": "preview",
            "allow_public": False, "policy_id": policy_id, "mutation": body}


def _receipt(client, kind, payload):
    pre = client.post("/api/guard/preflight", {"kind_id": kind, "payload": payload}, format="json")
    assert pre.status_code == 200, pre.json()
    detail = pre.json()["data"]
    assert detail["outcome"] == "confirm", detail
    confirmed = client.post("/api/guard/confirm/" + detail["challenge_id"], {}, format="json")
    assert confirmed.status_code == 200, confirmed.json()
    return confirmed.json()["data"]["token"]


def test_policy_admin_confirm_binds_entire_mutation_and_respects_roles():
    owner = "gatewayadmin_" + uuid4().hex[:8]
    _plugin(owner)
    admin, _ = _actor("plugin.gateway.view", "plugin.gateway.manage", "plugin.gateway.revoke")
    viewer, _ = _actor("plugin.gateway.view")
    ordinary, _ = _actor()
    _force_confirm(POLICY_KIND)
    body = _body(owner)
    payload = _guard_payload(body, owner)
    assert ordinary.get(BASE + "/policies").status_code == 403
    assert viewer.get(BASE + "/policies").status_code == 200
    assert viewer.post(BASE + "/policies", body, format="json").status_code == 403
    assert ordinary.post("/api/guard/preflight", {"kind_id": POLICY_KIND, "payload": payload}, format="json").status_code == 403
    assert admin.post(BASE + "/policies", body, format="json").status_code == 428
    receipt = _receipt(admin, POLICY_KIND, payload)
    tampered = {**body, "target_rules": [{**body["target_rules"][0], "ports": [18081]}]}
    assert admin.post(BASE + "/policies", tampered, format="json", HTTP_X_GUARD_RECEIPT=receipt).status_code == 403
    assert not GatewayPolicy.objects.filter(owner_plugin_id=owner).exists()
    receipt = _receipt(admin, POLICY_KIND, payload)
    created = admin.post(BASE + "/policies", body, format="json", HTTP_X_GUARD_RECEIPT=receipt)
    assert created.status_code == 201, created.json()
    policy = created.json()["data"]
    url = BASE + "/policies/" + policy["id"]
    assert viewer.get(url).status_code == 200
    assert policy["version"] == 1 and policy["approval_ref"]
    assert admin.post(BASE + "/policies", body, format="json", HTTP_X_GUARD_RECEIPT=receipt).status_code == 403
    patch = {"expected_version": 1, "idempotency_key": "edit-" + uuid4().hex,
             "outage_mode": "grace", "grace_seconds": 25, "enabled": False}
    receipt = _receipt(admin, POLICY_KIND, _guard_payload(patch, owner, policy["id"]))
    updated = admin.patch(url, patch, format="json", HTTP_X_GUARD_RECEIPT=receipt)
    assert updated.status_code == 200, updated.json()
    item = updated.json()["data"]
    assert item["version"] == 2 and item["outage_mode"] == "grace" and item["grace_seconds"] == 25 and item["enabled"] is False
    assert admin.get(BASE + "/policies", {"plugin": owner, "enabled": "false", "page_size": 1}).json()["data"]["total"] == 1
    invalid = {**patch, "expected_version": 2, "idempotency_key": "bad-" + uuid4().hex, "grace_seconds": 0}
    assert admin.patch(url, invalid, format="json", HTTP_X_GUARD_RECEIPT=_receipt(admin, POLICY_KIND, _guard_payload(invalid, owner, policy["id"]))).status_code == 400
    assert GatewayPolicy.objects.get(pk=policy["id"]).version == 2
    stale = {**patch, "idempotency_key": "stale-" + uuid4().hex}
    assert admin.patch(url, stale, format="json", HTTP_X_GUARD_RECEIPT=_receipt(admin, POLICY_KIND, _guard_payload(stale, owner, policy["id"]))).status_code == 409


def test_route_read_and_revoke_confirm_and_tombstone():
    owner = "gwrouteadmin_" + uuid4().hex[:8]
    endpoint = _setup_dynamic_service(owner)
    route = register_route(GatewayRegisterRouteCommand(plugin_id=owner, service="preview", resource_id="r42",
        endpoint_id=endpoint, ttl_seconds=120, idempotency_key=owner+"-route"))
    admin, _ = _actor("plugin.gateway.view", "plugin.gateway.revoke")
    viewer, _ = _actor("plugin.gateway.view")
    ordinary, _ = _actor()
    _force_confirm(REVOKE_KIND)
    url = BASE + "/routes/" + route.id
    detail = viewer.get(url)
    assert detail.status_code == 200, detail.json()
    assert detail.json()["data"]["resource_id"] == "r42"
    payload = {"expected_version": route.version, "reason": "test only", "idempotency_key": owner+"-revoke"}
    guard = {"route_id": route.id, "expected_version": route.version, "mutation": payload}
    assert ordinary.get(url).status_code == 403
    assert viewer.post(url + "/revoke", payload, format="json").status_code == 403
    assert viewer.post("/api/guard/preflight", {"kind_id": REVOKE_KIND, "payload": guard}, format="json").status_code == 403
    assert admin.post(url + "/revoke", payload, format="json").status_code == 428
    receipt = _receipt(admin, REVOKE_KIND, guard)
    revoked = admin.post(url + "/revoke", payload, format="json", HTTP_X_GUARD_RECEIPT=receipt)
    assert revoked.status_code == 202, revoked.json()
    assert revoked.json()["data"]["state"] == "revoked"
    assert GatewayRoute.objects.get(pk=route.id).state == "revoked"
    assert GatewayChange.objects.filter(object_id=route.id, kind="route_revoked").count() == 1


def test_team_approval_really_executes_and_rechecks_actor_permission():
    from src.apps.core.guard.contracts import ReviewerSourceRef, StagePolicy
    from src.apps.core.guard.models import GuardRequest
    from src.apps.core.guard.services.dispatch import dispatch_due

    owner = "gwteam_" + uuid4().hex[:8]
    _plugin(owner)
    submitter, actor = _actor("plugin.gateway.manage", "plugin.gateway.view")
    reviewer, reviewer_user = _actor("guard.center.access")
    ordinary, _ = _actor()
    from src.apps.setting.models import Settings
    Settings.objects.update_or_create(key="guard.preset", defaults={"value": "standard", "lastModifiedUser_id": actor.id})
    GuardPolicyOverride.objects.create(kind_id=POLICY_KIND, risk=int(Risk.LOW),
        policy=policy_to_dict(RiskPolicy(outcome="approval", stages=(
            StagePolicy(sources=(ReviewerSourceRef("user", str(reviewer_user.pk)),), required=1),
        ))))
    body = _body(owner)
    request = submitter.post(BASE + "/policies", body, format="json")
    assert request.status_code == 202, request.json()
    guard_id = request.json()["data"]["guard_id"]
    assert GuardRequest.objects.get(pk=guard_id).status == "pending"
    assert not GatewayPolicy.objects.filter(owner_plugin_id=owner).exists()
    # Same approved request cannot duplicate; same key with altered target is refused.
    duplicate = submitter.post(BASE + "/policies", body, format="json")
    assert duplicate.status_code == 202 and duplicate.json()["data"]["guard_id"] == guard_id
    changed = {**body, "target_rules": [{**body["target_rules"][0], "ports": [18081]}]}
    assert submitter.post(BASE + "/policies", changed, format="json").status_code in (400,403,409)
    assert ordinary.post("/api/guard/requests/" + guard_id + "/vote", {"decision": "approve"}, format="json").status_code == 403
    assert reviewer.post("/api/guard/requests/" + guard_id + "/vote", {"decision": "approve"}, format="json").status_code == 200
    dispatch_due()
    assert GuardRequest.objects.get(pk=guard_id).status == "succeeded"
    policy = GatewayPolicy.objects.get(owner_plugin_id=owner)
    assert str(policy.approval_ref) == guard_id and policy.version == 1 and policy.target_rules[0]["ports"] == [18080]
    assert GatewayChange.objects.filter(object_id=policy.id, kind="policy_upserted").count() == 1
    dispatch_due()
    assert GatewayChange.objects.filter(object_id=policy.id, kind="policy_upserted").count() == 1
    # Approval cannot carry a now-disabled requester through scope.
    patch = {"expected_version": 1, "outage_mode": "grace", "grace_seconds": 25,
             "idempotency_key": "team-edit-" + uuid4().hex}
    queued = submitter.patch(BASE + "/policies/" + str(policy.id), patch, format="json")
    assert queued.status_code == 202, queued.json()
    edit_guard_id = queued.json()["data"]["guard_id"]
    assert reviewer.post("/api/guard/requests/" + edit_guard_id + "/vote", {"decision": "approve"}, format="json").status_code == 200
    actor.disable = True
    actor.save(update_fields=["disable"])
    dispatch_due()
    assert GuardRequest.objects.get(pk=edit_guard_id).status == "failed"
    policy.refresh_from_db()
    assert policy.version == 1 and policy.outage_mode == "deny"


def test_route_admin_serializes_live_replica_watermark(monkeypatch):
    from src.apps.plugin.tests.test_gateway_sync import _signed_headers
    from django.test import Client

    owner = "gwwater_" + uuid4().hex[:8]
    secret = uuid4().hex + uuid4().hex
    monkeypatch.setenv("TENON_GATEWAY_INTERNAL_SECRET", secret)
    endpoint = _setup_dynamic_service(owner)
    route = register_route(GatewayRegisterRouteCommand(plugin_id=owner, service="preview", resource_id="r42",
        endpoint_id=endpoint, ttl_seconds=120, idempotency_key=owner+"-route"))
    client = Client()
    snapshot = BASE + "/internal/snapshot"
    ack = BASE + "/internal/ack"
    for gateway_id in ("water-a", "water-b"):
        boot = uuid4().hex
        response = client.get(snapshot, **_signed_headers(secret, "GET", snapshot, gateway_id, boot))
        assert response.status_code == 200, response.content
        result = client.post(ack, {"gateway_id": gateway_id, "boot_id": boot, "applied_revision": response.json()["data"]["revision"], "errors": []},
                             content_type="application/json", **_signed_headers(secret, "POST", ack, gateway_id, boot))
        assert result.status_code == 200, result.content
    viewer, _ = _actor("plugin.gateway.view")
    detail = viewer.get(BASE + "/routes/" + route.id)
    assert detail.status_code == 200, detail.json()
    data = detail.json()["data"]
    assert {"water-a", "water-b"}.issubset({s["gateway_id"] for s in data["replicas"]})
    assert data["last_sync_at"] and data["remaining_outage_seconds"] == 0


def test_route_listing_uses_one_fresh_watermark_and_preserves_replica_consistency(monkeypatch):
    from src.apps.plugin.services.gateway import policies, routes
    from src.apps.plugin.services.gateway.repository import GatewayReplicaWatermark

    owner = "gwwaterbulk_" + uuid4().hex[:8]
    ids = []
    for i in range(5):
        name = f"{owner}_{i}"
        endpoint = _setup_dynamic_service(name)
        route = register_route(GatewayRegisterRouteCommand(plugin_id=name, service="preview", resource_id="r42",
            endpoint_id=endpoint, ttl_seconds=120, idempotency_key=name+"-route"))
        ids.append(route.id)
    viewer, _ = _actor("plugin.gateway.view")
    snapshots = []
    def read():
        snapshots.append(1)
        if len(snapshots) == 1:
            return (GatewayReplicaWatermark(gateway_id="fresh", boot_id="first", applied_revision=10000,
                                             updated_at_ms=1000, errors=()),)
        return ()
    monkeypatch.setattr(policies, "list_ready_gateway_watermarks", read)
    monkeypatch.setattr(routes, "list_ready_gateway_watermarks", read)
    response = viewer.get(BASE+"/routes", {"search": owner, "page_size": 20})
    assert response.status_code == 200, response.json()
    assert len(snapshots) == 1
    items = response.json()["data"]["items"]
    assert {item["id"] for item in items} == set(ids)
    assert all(item["applied_replicas"] == item["required_replicas"] == 1
               and item["replicas"][0]["boot_id"] == "first" for item in items)
    response = viewer.get(BASE+"/routes/"+ids[0])
    assert response.status_code == 200 and len(snapshots) == 2
    assert response.json()["data"]["replicas"] == []
    assert response.json()["data"]["applied_replicas"] == 0
