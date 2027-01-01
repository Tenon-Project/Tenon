from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
import secrets
import subprocess
from threading import Thread
import time
from urllib.parse import parse_qs, urlsplit
import uuid

import pytest
import requests

from src.apps.plugin.models import GatewayRoute
from src.apps.plugin.ports.gateway import GatewayRegisterRouteCommand, GatewayRevokeAccessCommand
from src.util.jwtUtils import generate_access_token
from src.apps.user_manager.models import User
from src.apps.plugin.services.gateway.routes import register_route, revoke_resource_access
from src.apps.plugin.tests.test_gateway_routes import _setup_dynamic_service
from src.tests.security.test_gateway_ingress import _issue_cert_pair


@pytest.mark.skipif(not os.getenv("TENON_TEST_GATEWAY_BIN"), reason="需要独立网关程序和隔离 Redis")
def test_two_live_gateway_replicas(request, settings, transactional_db, tmp_path, monkeypatch, unused_tcp_port_factory):
    settings.MEDIA_URL = "/media/"
    settings.STATIC_URL = "/static/"
    live_server = request.getfixturevalue("live_server")
    secret = secrets.token_hex(32)
    monkeypatch.setenv("TENON_GATEWAY_INTERNAL_SECRET", secret)
    monkeypatch.setenv("GATEWAY_PANEL_PUBLIC_URL", "https://panel.example.test:38443")
    now = datetime.now(timezone.utc)
    cert, key = _issue_cert_pair(["localhost"], not_before=now - timedelta(minutes=1),
                                 not_after=now + timedelta(hours=1))
    (tmp_path / "gateway.crt").write_bytes(cert)
    (tmp_path / "gateway.key").write_bytes(key)
    bases = []
    with ExitStack() as stack:
        session = stack.enter_context(requests.Session())
        session.trust_env = False
        for name in ("gateway-a", "gateway-b"):
            addresses = {
                f"GATEWAY_{listener}_ADDR": f"127.0.0.1:{unused_tcp_port_factory()}"
                for listener in ("MTLS", "WS", "INTERNAL_GRPC", "SERVICE_PROXY")
            }
            base = "http://" + addresses["GATEWAY_SERVICE_PROXY_ADDR"]
            bases.append(base)
            proc = subprocess.Popen([os.environ["TENON_TEST_GATEWAY_BIN"]], cwd=tmp_path, env={
                **addresses, "GATEWAY_ID": name, "REDIS_URL": settings.CACHES["default"]["LOCATION"],
                "TENON_PANEL_INTERNAL_URL": live_server.url, "TENON_GATEWAY_INTERNAL_SECRET": secret,
                "GATEWAY_TLS_CERT_PATH": "gateway.crt", "GATEWAY_TLS_KEY_PATH": "gateway.key",
                "GATEWAY_CA_CERT_PATH": "gateway.crt", "GATEWAY_SERVICE_PROXY_SYNC_INTERVAL": "250ms",
                "GATEWAY_PANEL_PUBLIC_URL": "https://panel.example.test:38443",
            })
            stack.callback(proc.wait, timeout=10)
            stack.callback(proc.terminate)
            for _ in range(100):
                assert proc.poll() is None
                try:
                    health = session.get(base + "/_gateway/healthz", timeout=1).json()
                    if health.get("ready") and health.get("gateway_id") == name:
                        break
                except requests.ConnectionError:
                    pass
                time.sleep(0.1)
            else:
                pytest.fail(f"{name} 未同步快照")

        owner = "gw_live_" + uuid.uuid4().hex[:8]
        seen = []

        class Upstream(BaseHTTPRequestHandler):
            def do_GET(self):
                seen.append((self.path, self.headers.get("Cookie"), self.headers.get("Authorization")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

        upstream = stack.enter_context(ThreadingHTTPServer(("127.0.0.1", 0), Upstream))
        thread = Thread(target=upstream.serve_forever, daemon=True)
        thread.start()
        stack.callback(thread.join, timeout=3)
        stack.callback(upstream.shutdown)
        endpoint = _setup_dynamic_service(owner, port=upstream.server_port)
        result = register_route(GatewayRegisterRouteCommand(
            plugin_id=owner, service="preview", resource_id="r42", endpoint_id=endpoint,
            ttl_seconds=120, idempotency_key="live-r42",
        ))
        route = GatewayRoute.objects.select_related("namespace").get(pk=result.id)
        for _ in range(100):
            route.refresh_from_db()
            if route.state == "active":
                break
            time.sleep(0.1)
        assert route.state == "active"
        subjects = []
        for index, (base, peer) in enumerate(zip(bases, reversed(bases))):
            user = User.objects.create(userName=f"{owner}_{index}", password="x", passwordSalt=uuid.uuid4().hex)
            headers = {"Host": route.namespace.host_ascii, "Accept": "text/html", "Sec-Fetch-Mode": "navigate"}
            response = session.get(base + "/", headers=headers, allow_redirects=False, timeout=3)
            assert response.status_code == 303, response.text
            assert response.headers["Location"].startswith("https://panel.example.test:38443/gateway/access?intent_id=")
            intent = parse_qs(urlsplit(response.headers["Location"]).query)["intent_id"][0]
            ticket_url = live_server.url + "/api/plugins/gateway/ticket"
            body = {"intent_id": intent}
            denied = session.post(ticket_url, json=body, timeout=3)
            assert denied.status_code in (401, 403)
            issued = session.post(ticket_url, json=body, headers={
                "Authorization": "Bearer " + generate_access_token(user.pk, user.userName),
            }, timeout=3)
            assert issued.status_code == 201, issued.json().get("message")
            assert "no-store" in issued.headers["Cache-Control"]
            ticket = issued.json()["data"]
            exchange = urlsplit(ticket["exchange_url"])
            assert exchange.hostname == route.namespace.host_ascii
            assert exchange.port == 38443
            form = {"intent_id": intent, "ticket": ticket["ticket"]}
            exchange_headers = {
                "Origin": "https://panel.example.test:38443",
                "Host": exchange.hostname,
                "Cookie": "_tenon_gw_bind=" + response.cookies["_tenon_gw_bind"],
            }
            redeemed = session.post(peer + exchange.path, data=form, headers=exchange_headers,
                                    allow_redirects=False, timeout=3)
            assert redeemed.status_code == 303, redeemed.text
            replay = session.post(base + exchange.path, data=form, headers=exchange_headers,
                                  allow_redirects=False, timeout=3)
            assert replay.status_code in (401, 403, 410)
            cookie, = [c for c in redeemed.cookies if c.name.startswith("_tenon_gw_sess_")]
            before = len(seen)
            upstream_response = session.get(base + "/inspect", headers={
                "Host": exchange.hostname, "Cookie": f"{cookie.name}={cookie.value}",
                "Authorization": "Bearer test-only",
            }, allow_redirects=False, timeout=3)
            assert upstream_response.status_code == 200, upstream_response.text
            assert upstream_response.content == b"ok"
            assert seen[before:] == [("/inspect", None, None)]
            subjects.append((user.pk, {"Host": exchange.hostname, "Cookie": f"{cookie.name}={cookie.value}"}))

        revoked = revoke_resource_access(GatewayRevokeAccessCommand(
            plugin_id=owner, service="preview", resource_id="r42", subject_id=str(subjects[0][0]),
            idempotency_key="live-revoke",
        ))
        for base in bases:
            for _ in range(100):
                if session.get(base + "/_gateway/healthz", timeout=1).json()["revision"] >= revoked.revision:
                    break
                time.sleep(0.1)
            else:
                pytest.fail("撤权修订未送达")
            before = len(seen)
            blocked = session.get(base + "/inspect", headers=subjects[0][1], allow_redirects=False, timeout=3)
            assert blocked.status_code in (401, 403)
            assert len(seen) == before
            allowed = session.get(base + "/inspect", headers=subjects[1][1], timeout=3)
            assert allowed.status_code == 200
            assert len(seen) == before + 1
