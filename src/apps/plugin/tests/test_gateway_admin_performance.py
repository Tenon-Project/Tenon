"""隔离 PG/Redis 上的真实 HTTP 网关管理端性能采样（按需启用）。"""
from concurrent.futures import ThreadPoolExecutor
from math import ceil
import os
from statistics import median
from time import perf_counter
from uuid import uuid4

from django.db import connection
from django.test.utils import CaptureQueriesContext
import pytest
import requests

from src.apps.plugin.models import GatewayPolicy
from src.apps.plugin.ports.gateway import GatewayRegisterRouteCommand
from src.apps.plugin.services.gateway.routes import register_route
from src.apps.plugin.tests.test_gateway_admin import (
    BASE, POLICY_KIND, REVOKE_KIND, _actor, _body, _force_confirm, _guard_payload, _plugin,
)
from src.apps.plugin.tests.test_gateway_routes import _setup_dynamic_service
from src.util.jwtUtils import generate_access_token


def _measure(samples):
    return f"P50={median(samples):.2f}ms/P95={sorted(samples)[ceil(0.95*len(samples))-1]:.2f}ms/max={max(samples):.2f}ms"


@pytest.mark.skipif(os.getenv("TENON_TEST_GATEWAY_ADMIN_PERF") != "1", reason="按需运行真实性能采样")
@pytest.mark.django_db(transaction=True)
def test_gateway_management_http_performance(request, settings, monkeypatch):
    from src.apps.plugin.tests.test_gateway_sync import _signed_headers
    from django.test import Client
    settings.MEDIA_URL = "/media/"
    settings.STATIC_URL = "/static/"
    server = request.getfixturevalue("live_server")
    client, user = _actor("plugin.gateway.view", "plugin.gateway.manage", "plugin.gateway.revoke")
    token = generate_access_token(user.pk, user.userName)
    headers = {"Authorization": "Bearer " + token}
    owner = "perf_" + uuid4().hex[:8]
    secret = uuid4().hex + uuid4().hex
    monkeypatch.setenv("TENON_GATEWAY_INTERNAL_SECRET", secret)
    for i in range(40):
        name = f"{owner}_{i}"
        endpoint = _setup_dynamic_service(name)
        route = register_route(GatewayRegisterRouteCommand(plugin_id=name, service="preview", resource_id="r42",
            endpoint_id=endpoint, ttl_seconds=3600, idempotency_key=name+"-route"))
    # Two replicas through the normal signed snapshot/ACK path.
    server_client = Client()
    snapshot, ack = BASE + "/internal/snapshot", BASE + "/internal/ack"
    for gateway_id in ("perf-a", "perf-b"):
        boot = uuid4().hex
        response = server_client.get(snapshot, **_signed_headers(secret, "GET", snapshot, gateway_id, boot))
        assert response.status_code == 200
        result = server_client.post(ack, {"gateway_id": gateway_id, "boot_id": boot, "applied_revision": response.json()["data"]["revision"], "errors": []},
             content_type="application/json", **_signed_headers(secret, "POST", ack, gateway_id, boot))
        assert result.status_code == 200
    policy = GatewayPolicy.objects.get(owner_plugin_id=name)
    cases = {
        "policy-list": (BASE+"/policies", {"page_size": 40}),
        "policy-filter": (BASE+"/policies", {"plugin": name}),
        "policy-detail": (BASE+"/policies/"+str(policy.id), {}),
        "route-list": (BASE+"/routes", {"page_size": 40}),
        "route-filter": (BASE+"/routes", {"plugin": name}),
        "route-detail": (BASE+"/routes/"+route.id, {}),
    }
    for label, (path, params) in cases.items():
        def visit(_):
            start = perf_counter()
            response = requests.get(server.url+path, params=params, headers=headers, timeout=15)
            duration = (perf_counter()-start)*1000
            assert response.status_code == 200, response.text[:250]
            return duration, len(response.content)
        for i in range(3):
            visit(i)
        with ThreadPoolExecutor(max_workers=4) as pool:
            result = list(pool.map(visit, range(40)))
        with CaptureQueriesContext(connection) as queries:
            response = client.get(path, params)
        assert response.status_code == 200, response.content
        print(f"GWPERF {label} n=40 c=4 {_measure([r[0] for r in result])} SQL={len(queries)} bytes={min(r[1] for r in result)}-{max(r[1] for r in result)}", flush=True)
    # Three independent confirmed mutations through the live HTTP entry.
    _force_confirm(POLICY_KIND)
    _force_confirm(REVOKE_KIND)
    mutation_owner = owner+"_change"
    _plugin(mutation_owner)
    body = _body(mutation_owner)
    def timed_post(label, path, data, method="POST", expected=200, more_headers=None):
        start = perf_counter()
        response = requests.request(method, server.url+path, json=data, headers={**headers, **(more_headers or {})}, timeout=15)
        dt = (perf_counter()-start)*1000
        assert response.status_code == expected, response.text[:300]
        print(f"GWPERF {label} {dt:.2f}ms bytes={len(response.content)}", flush=True)
        return response.json()["data"]
    def confirmed(kind, payload):
        data = timed_post(kind+" preflight", "/api/guard/preflight", {"kind_id": kind, "payload": payload})
        token = timed_post(kind+" confirm", "/api/guard/confirm/"+data["challenge_id"], {})["token"]
        return {"X-Guard-Receipt": token}
    approved = confirmed(POLICY_KIND, _guard_payload(body, mutation_owner))
    created = timed_post("policy create", BASE+"/policies", body, expected=201, more_headers=approved)
    patch = {"expected_version": 1, "idempotency_key": "edit-"+uuid4().hex, "outage_mode": "grace", "grace_seconds": 25}
    approved = confirmed(POLICY_KIND, _guard_payload(patch, mutation_owner, created["id"]))
    timed_post("policy patch", BASE+"/policies/"+created["id"], patch, method="PATCH", more_headers=approved)
    revoke = {"expected_version": route.version, "reason": "perf test", "idempotency_key": "revoke-"+uuid4().hex}
    approved = confirmed(REVOKE_KIND, {"route_id": route.id, "expected_version": route.version, "mutation": revoke})
    timed_post("route revoke", BASE+"/routes/"+route.id+"/revoke", revoke, expected=202, more_headers=approved)
