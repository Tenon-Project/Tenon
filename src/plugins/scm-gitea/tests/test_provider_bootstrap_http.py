from __future__ import annotations

import json

from src.plugin_sdk.request import PluginRequest, PluginRequestIdentity
from src.plugin_sdk.testing import FakeRequest


def _json(response):
    return json.loads(response.content.decode("utf-8"))


def _request(*, method="POST", data=None, user_id=1):
    raw = FakeRequest(
        method=method,
        path="/provider/bootstrap",
        data=data or {},
        user_id=user_id,
    )
    return PluginRequest(
        raw=raw,
        method=method,
        identity=PluginRequestIdentity(user_id=user_id or None),
    )


def test_provider_bootstrap_route_is_admin_only_and_supports_status():
    from backend import hooks
    from src.plugin_sdk.hook_registry import HookRegistry

    routes = {
        item["path"]: item
        for item in HookRegistry.to_manifest_dict(HookRegistry.collect(hooks))["api_routes"]
    }
    assert routes["provider/bootstrap"]["methods"] == ["GET", "POST"]
    assert routes["provider/bootstrap"]["required_permission"] == (
        "plugin.scm-gitea.admin"
    )


def test_provider_bootstrap_http_requires_confirmation_and_never_returns_password(monkeypatch):
    import backend

    calls = []

    class ControlPlane:
        @staticmethod
        def status():
            return {"ready": False, "operation": None}

        @staticmethod
        def request(**kwargs):
            calls.append(kwargs)
            return {
                "operation_id": "11111111-1111-4111-8111-111111111111",
                "state": "queued",
                "ready": False,
                "attempts": 0,
                "error_code": "",
            }

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_provider_bootstrap_control_plane", lambda: ControlPlane())
    monkeypatch.setattr(plugin, "write_audit", lambda *args, **kwargs: None)

    status = plugin.api_provider_bootstrap(_request(method="GET", user_id=1))
    rejected = plugin.api_provider_bootstrap(_request(
        data={
            "confirm": "WRONG",
            "password": "one-time-bootstrap-password-32",
            "idempotency_key": "bootstrap-install-0001",
        },
        user_id=1,
    ))
    accepted = plugin.api_provider_bootstrap(_request(
        data={
            "confirm": "BOOTSTRAP",
            "password": "one-time-bootstrap-password-32",
            "idempotency_key": "bootstrap-install-0001",
        },
        user_id=1,
    ))

    assert _json(status)["data"] == {"ready": False, "operation": None}
    assert rejected.status_code == 400
    assert calls == [{
        "requested_by_user_id": 1,
        "password": "one-time-bootstrap-password-32",
        "confirm": "BOOTSTRAP",
        "idempotency_key": "bootstrap-install-0001",
    }]
    response_body = accepted.content.decode("utf-8")
    assert "one-time-bootstrap-password-32" not in response_body
    assert "plugin-secret" not in response_body
    assert accepted["Cache-Control"] == "no-store, max-age=0"
