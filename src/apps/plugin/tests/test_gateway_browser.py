import os
from pathlib import Path
import secrets
import subprocess
import time

import pytest
import requests

from src.apps.permission_manager.models import GroupPermissionNode, PermissionGroup, UserGroupMembership
from src.apps.plugin.models import GatewayPolicy, GatewayRoute
from src.apps.plugin.ports.gateway import GatewayRegisterRouteCommand
from src.apps.plugin.services.gateway.routes import register_route
from src.apps.plugin.tests.test_gateway_admin import _plugin, _force_confirm, POLICY_KIND, REVOKE_KIND
from src.apps.plugin.tests.test_gateway_routes import _setup_dynamic_service

from src.apps.user_manager.models import User
from src.util.passwordUtils import encrypt_password


@pytest.mark.skipif(os.getenv("TENON_TEST_GATEWAY_BROWSER") != "1", reason="需要 Chromium 和 Vite")
def test_gateway_browser(request, settings, transactional_db, unused_tcp_port):
    settings.MEDIA_URL = "/media/"
    settings.STATIC_URL = "/static/"
    server = request.getfixturevalue("live_server")
    password = secrets.token_urlsafe(20) + "7!aA"
    for name in ("gatewayadmin", "gatewayviewer", "gatewayuser"):
        hashed, salt = encrypt_password(password)
        user = User.objects.create(userName=name, realName=name, email=f"{name}@example.test",
                                   password=hashed, passwordSalt=salt, disable=False, isNewUser=False)
        if name in {"gatewayadmin", "gatewayviewer"}:
            group = PermissionGroup.objects.create(key=name, name=name)
            GroupPermissionNode.objects.create(group=group, node="*" if name == "gatewayadmin" else "plugin.gateway.view", value=True)
            UserGroupMembership.objects.create(user=user, group=group)
    owner = "gw_browser_admin"
    _plugin(owner)
    _force_confirm(POLICY_KIND)
    _force_confirm(REVOKE_KIND)
    endpoint = _setup_dynamic_service("gw_browser_route")
    fixture = register_route(GatewayRegisterRouteCommand(plugin_id="gw_browser_route", service="preview",
        resource_id="r42", endpoint_id=endpoint, ttl_seconds=600, idempotency_key="browser-fixture-route"))
    frontend = Path(__file__).resolve().parents[4] / "web_develop"
    base = f"http://127.0.0.1:{unused_tcp_port}"
    vite = subprocess.Popen(
        ["node", "node_modules/vite/bin/vite.js", "--host", "127.0.0.1", "--strictPort", "--port", str(unused_tcp_port)],
        cwd=frontend, env={**os.environ, "VITE_API_PROXY_TARGET": server.url},
    )
    try:
        for _ in range(100):
            assert vite.poll() is None
            try:
                if requests.get(base, timeout=2).ok:
                    break
            except requests.ConnectionError:
                time.sleep(0.1)
        subprocess.run(["node", "tests/security/gatewayBrowser.mjs", base], cwd=frontend,
                       env={**os.environ, "TENON_BROWSER_PASSWORD": password,
                            "TENON_BROWSER_GATEWAY_POLICY_OWNER": owner,
                            "TENON_BROWSER_GATEWAY_ROUTE_ID": fixture.id}, check=True, timeout=180)
        policy = GatewayPolicy.objects.get(owner_plugin_id=owner, service="preview")
        assert policy.version == 3 and policy.outage_mode == "grace" and policy.grace_seconds == 30 and not policy.enabled
        assert GatewayRoute.objects.get(pk=fixture.id).state == "revoked"
    finally:
        vite.terminate()
        vite.wait(timeout=10)
