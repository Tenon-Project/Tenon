from __future__ import annotations

import hashlib
import json
from types import SimpleNamespace
from datetime import timezone

import pytest


class FakeStore:
    def __init__(self):
        self.ticket_nonces = {}
        self.assertions = {}
        self.revoked_after = {}

    def issue_sso_ticket_nonce(self, record):
        watermark = self.revoked_after.get(record["user_id"])
        if watermark is not None and record["issued_at"] <= watermark:
            raise PermissionError("SSO session was revoked")
        self.ticket_nonces[record["nonce_hash"]] = dict(record, consumed=False)

    def exchange_sso_ticket(
        self,
        *,
        nonce_hash,
        user_id,
        audience,
        ticket_issued_at,
        now,
        assertion,
    ):
        record = self.ticket_nonces.get(nonce_hash)
        watermark = self.revoked_after.get(user_id)
        if (
            not record
            or record["consumed"]
            or record["user_id"] != user_id
            or record["audience"] != audience
            or record["expires_at"] <= now
            or (watermark is not None and ticket_issued_at <= watermark)
        ):
            return None
        record["consumed"] = True
        self.assertions[assertion["assertion_hash"]] = dict(assertion, consumed=False)
        return {"nonce": dict(record), "assertion": dict(assertion)}

    def get_sso_assertion(self, *, assertion_hash, now):
        record = self.assertions.get(assertion_hash)
        if not record or record["expires_at"] <= now or record.get("revoked"):
            return None
        return dict(record)

    def apply_sso_revocation(self, *, user_id, event_id, reason, occurred_at):
        now = int(occurred_at.astimezone(timezone.utc).timestamp())
        if self.revoked_after.get(user_id, -1) >= now:
            return 0
        self.revoked_after[user_id] = now
        count = 0
        for record in self.assertions.values():
            if record["user_id"] == user_id and not record.get("revoked"):
                record["revoked"] = now
                count += 1
        return count


def _service(store=None, clock=lambda: 1_752_355_200, secret=b"s" * 32):
    from backend.services.sso import GiteaSsoService

    return GiteaSsoService(
        store=store or FakeStore(),
        signing_secret=secret,
        clock=clock,
        nonce_factory=lambda: "nonce-0123456789abcdef0123456789abcdef",
        assertion_factory=lambda: "assertion-0123456789abcdef0123456789abcdef",
    )


def test_signed_sso_ticket_is_single_use_and_session_assertion_is_reusable():
    store = FakeStore()
    service = _service(store)

    ticket = service.issue_ticket(
        user_id=42,
        gitea_username="sm-u-42",
        email="user@example.test",
        next_path="/org/demo",
    )
    exchanged = service.exchange_ticket(ticket)

    assert exchanged == {
        "assertion": "assertion-0123456789abcdef0123456789abcdef",
        "next_path": "/org/demo",
        "expires_in": 7200,
    }
    assert service.resolve_assertion(exchanged["assertion"])["gitea_username"] == "sm-u-42"
    assert service.resolve_assertion(exchanged["assertion"])["gitea_username"] == "sm-u-42"
    with pytest.raises(PermissionError, match="ticket"):
        service.exchange_ticket(ticket)


def test_sso_ticket_rejects_tampering_expiry_and_unsafe_redirects():
    service = _service()
    ticket = service.issue_ticket(
        user_id=42,
        gitea_username="sm-u-42",
        email="user@example.test",
        next_path="/",
    )

    with pytest.raises(PermissionError, match="signature"):
        service.exchange_ticket(ticket[:-1] + ("A" if ticket[-1] != "A" else "B"))
    with pytest.raises(ValueError, match="next_path"):
        service.issue_ticket(
            user_id=42,
            gitea_username="sm-u-42",
            email="user@example.test",
            next_path="//evil.example/",
        )

    expired = _service(clock=lambda: 1_752_355_261)
    expired._store = service._store
    with pytest.raises(PermissionError):
        expired.exchange_ticket(ticket)


def test_sso_store_never_receives_plain_ticket_or_assertion():
    store = FakeStore()
    service = _service(store)
    ticket = service.issue_ticket(
        user_id=7,
        gitea_username="sm-u-7",
        email="seven@example.test",
        next_path="/",
    )
    exchanged = service.exchange_ticket(ticket)

    assert set(store.ticket_nonces) == {
        hashlib.sha256(b"nonce-0123456789abcdef0123456789abcdef").hexdigest()
    }
    assert set(store.assertions) == {
        hashlib.sha256(exchanged["assertion"].encode()).hexdigest()
    }


def test_signing_secret_rotation_invalidates_existing_assertions():
    store = FakeStore()
    original = _service(store, secret=b"s" * 32)
    ticket = original.issue_ticket(
        user_id=7,
        gitea_username="sm-u-7",
        email="seven@example.test",
        next_path="/",
    )
    assertion = original.exchange_ticket(ticket)["assertion"]

    rotated = _service(store, secret=b"t" * 32)

    with pytest.raises(PermissionError, match="assertion"):
        rotated.resolve_assertion(assertion)


def test_logout_revokes_all_assertions_for_ticket_user():
    store = FakeStore()
    service = _service(store)
    ticket = service.issue_ticket(
        user_id=42,
        gitea_username="sm-u-42",
        email="user@example.test",
        next_path="/",
    )
    assertion = service.exchange_ticket(ticket)["assertion"]

    assert service.revoke_assertion_sessions(assertion) == 1
    with pytest.raises(PermissionError, match="assertion"):
        service.resolve_assertion(assertion)


def test_ticket_issued_before_logout_cannot_be_exchanged_after_revocation():
    store = FakeStore()
    service = _service(store)
    ticket = service.issue_ticket(
        user_id=42,
        gitea_username="sm-u-42",
        email="user@example.test",
        next_path="/",
    )

    assert service.revoke_user_sessions(42) == 0
    with pytest.raises(PermissionError, match="ticket"):
        service.exchange_ticket(ticket)


def _plugin_with_sso(monkeypatch):
    import backend

    class Service:
        def issue_ticket(self, **kwargs):
            assert kwargs["user_id"] == 42
            assert kwargs["gitea_username"] == "sm-u-42"
            return "signed-ticket"

        def exchange_ticket(self, ticket):
            assert ticket == "signed-ticket"
            return {"assertion": "a" * 40, "next_path": "/org/demo", "expires_in": 7200}

        def resolve_assertion(self, assertion):
            assert assertion == "a" * 40
            return {
                "user_id": 42,
                "gitea_username": "sm-u-42",
                "email": "old@example.test",
            }

        def revoke_assertion_sessions(self, assertion):
            assert assertion == "a" * 40
            return 1

    plugin = backend.ScmGiteaPlugin()
    settings = {
        "public_url": "https://git.panel.example.test/",
        "public_url_style": "subdomain",
        "panel_public_url": "https://panel.example.test",
    }
    monkeypatch.setattr(plugin, "get_setting", lambda key, default=None: settings.get(key, default))
    monkeypatch.setattr(plugin, "host_get_user_summary", lambda user_id: {
        "id": user_id,
        "email": "current@example.test",
        "is_active": True,
    })
    monkeypatch.setattr(plugin, "host_get_user_account_status", lambda user_id: {
        "user_id": user_id,
        "email": "current@example.test",
        "is_active": True,
    })
    monkeypatch.setattr(plugin, "_sso_service", lambda: Service())
    return plugin


def test_sso_http_handlers_issue_exchange_and_authenticate_host_cookie(monkeypatch):
    plugin = _plugin_with_sso(monkeypatch)
    issue_request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"next_path":"/org/demo"}',
        headers={"Content-Type": "application/json"},
        jwt_payload=SimpleNamespace(user_id=42, username="panel-user", is_node=False, node_uuid=None),
    )
    issued = plugin.api_issue_sso_ticket(issue_request)
    issued_data = json.loads(issued.content)["data"]
    assert issued_data["ticket"] == "signed-ticket"
    assert issued_data["post_url"] == "https://git.panel.example.test/_panel_sso"

    exchange_request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"ticket":"signed-ticket"}',
        headers={
            "Host": "git.panel.example.test",
            "Origin": "https://panel.example.test",
            "Content-Type": "application/json",
        },
        jwt_payload=None,
    )
    exchanged = plugin.api_exchange_sso_ticket(exchange_request)
    assert exchanged.status_code == 303
    assert exchanged["Location"] == "/org/demo"
    assert exchanged.cookies["__Host-sm-gitea-sso"]["secure"] is True

    auth_request = SimpleNamespace(
        method="GET",
        GET={},
        body=b"",
        headers={
            "Host": "git.panel.example.test",
            "Cookie": "__Host-sm-gitea-sso=" + "a" * 40,
        },
        jwt_payload=None,
    )
    authenticated = plugin.api_authenticate_gitea_ui(auth_request)
    assert authenticated.status_code == 204
    assert authenticated["X-WEBAUTH-USER"] == "sm-u-42"
    assert authenticated["X-WEBAUTH-EMAIL"] == "current@example.test"


def test_sso_exchange_rejects_cross_origin_and_spoofed_host(monkeypatch):
    plugin = _plugin_with_sso(monkeypatch)
    for host, origin in (
        ("evil.example.test", "https://panel.example.test"),
        ("git.panel.example.test", "https://evil.example.test"),
    ):
        request = SimpleNamespace(
            method="POST",
            GET={},
            body=b'{"ticket":"signed-ticket"}',
            headers={"Host": host, "Origin": origin, "Content-Type": "application/json"},
            jwt_payload=None,
        )
        assert plugin.api_exchange_sso_ticket(request).status_code in {400, 403}


def test_sso_allows_exact_loopback_http_without_allowing_external_http(monkeypatch):
    plugin = _plugin_with_sso(monkeypatch)
    settings = {
        "public_url": "http://localhost/",
        "public_url_style": "subdomain",
        "panel_public_url": "http://127.0.0.1",
    }
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: settings.get(key, default),
    )
    issue_request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"next_path":"/org/demo"}',
        headers={"Content-Type": "application/json"},
        jwt_payload=SimpleNamespace(
            user_id=42,
            username="panel-user",
            is_node=False,
            node_uuid=None,
        ),
    )

    issued = plugin.api_issue_sso_ticket(issue_request)

    assert issued.status_code == 200
    assert json.loads(issued.content)["data"]["post_url"] == (
        "http://localhost/_panel_sso"
    )
    assert plugin._valid_sso_origin("http://127.0.0.1") is True
    settings["panel_public_url"] = "http://panel.example.test"
    assert plugin._valid_sso_origin("http://panel.example.test") is False
    settings["public_url"] = "http://git.example.test/"
    assert plugin.api_issue_sso_ticket(issue_request).status_code == 503


def test_sso_issue_prefixes_project_gitea_path_without_changing_ticket_scope(monkeypatch):
    plugin = _plugin_with_sso(monkeypatch)
    project_id = "493984ac-5929-40ed-9ef2-524a4b4b3a54"
    settings = {
        "public_url": "http://localhost",
        "public_url_style": "base_path",
        "public_base_path": "/panel/plugins/training",
        "panel_public_url": "http://localhost",
    }
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: settings.get(key, default),
    )
    issue_request = SimpleNamespace(
        method="POST",
        GET={},
        body=json.dumps({"next_path": "/org/demo", "project_id": project_id}).encode(),
        headers={"Content-Type": "application/json"},
        jwt_payload=SimpleNamespace(
            user_id=42,
            username="panel-user",
            is_node=False,
            node_uuid=None,
        ),
    )

    issued = plugin.api_issue_sso_ticket(issue_request)
    issued_data = json.loads(issued.content)["data"]

    assert issued_data["post_url"] == (
        "http://localhost/panel/plugins/training/"
        f"{project_id}/gitea/_panel_sso"
    )


def test_disabled_user_auth_request_expires_sso_cookie(monkeypatch):
    plugin = _plugin_with_sso(monkeypatch)
    monkeypatch.setattr(plugin, "host_get_user_account_status", lambda user_id: {
        "user_id": user_id,
        "email": "current@example.test",
        "is_active": False,
    })
    request = SimpleNamespace(
        method="GET",
        GET={},
        body=b"",
        headers={
            "Host": "git.panel.example.test",
            "Cookie": "__Host-sm-gitea-sso=" + "a" * 40,
        },
        jwt_payload=None,
    )

    response = plugin.api_authenticate_gitea_ui(request)

    assert response.status_code == 401
    assert "Max-Age=0" in response["Set-Cookie"]


def test_missing_sso_secret_fails_closed_without_leaking_host_error(monkeypatch):
    plugin = _plugin_with_sso(monkeypatch)
    monkeypatch.setattr(
        plugin,
        "_sso_service",
        lambda: (_ for _ in ()).throw(RuntimeError("secret unavailable")),
    )

    issue_request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"next_path":"/"}',
        headers={"Content-Type": "application/json"},
        jwt_payload=SimpleNamespace(user_id=42, username="panel-user", is_node=False, node_uuid=None),
    )
    issue_response = plugin.api_issue_sso_ticket(issue_request)
    assert issue_response.status_code == 503

    auth_request = SimpleNamespace(
        method="GET",
        GET={},
        body=b"",
        headers={
            "Host": "git.panel.example.test",
            "Cookie": "__Host-sm-gitea-sso=" + "a" * 40,
        },
        jwt_payload=None,
    )
    auth_response = plugin.api_authenticate_gitea_ui(auth_request)
    assert auth_response.status_code == 401
    assert "Max-Age=0" in auth_response["Set-Cookie"]


def test_admin_can_initialize_or_rotate_sso_secret_without_receiving_plaintext(monkeypatch):
    from backend import hooks
    from src.plugin_sdk.hook_registry import HookRegistry

    manifest = HookRegistry.to_manifest_dict(HookRegistry.collect(hooks))
    assert any(item['action'] == 'scm.gitea.sso_secret.rotate' and item['module'] == 'ScmGitea'
               for item in manifest['audit_actions'])
    plugin = _plugin_with_sso(monkeypatch)
    stored = []
    audits = []
    monkeypatch.setattr(
        plugin,
        "host_store_secret",
        lambda namespace, key, value, **kwargs: stored.append(
            (namespace, key, value, kwargs)
        ),
    )
    monkeypatch.setattr(plugin, "write_audit", lambda *args: audits.append(args))
    request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"confirm":"ROTATE"}',
        headers={"Content-Type": "application/json"},
        jwt_payload=SimpleNamespace(user_id=42, username="panel-user", is_node=False, node_uuid=None),
    )

    response = plugin.api_rotate_sso_secret(request)
    payload = json.loads(response.content)

    assert response.status_code == 200
    assert payload["data"] == {"configured": True, "active_sessions_invalidated": True}
    assert len(stored) == 1
    assert stored[0][0:2] == ("sso", "ticket-signing-key")
    assert len(stored[0][2]) >= 64
    assert stored[0][2] not in response.content.decode("utf-8")
    assert "actor_id" not in stored[0][3]
    assert audits[0][1] == "scm.gitea.sso_secret.rotate"


def test_sso_secret_rotation_requires_exact_confirmation(monkeypatch):
    plugin = _plugin_with_sso(monkeypatch)
    stored = []
    monkeypatch.setattr(plugin, "host_store_secret", lambda *args, **kwargs: stored.append(args))
    request = SimpleNamespace(
        method="POST",
        GET={},
        body=b'{"confirm":true}',
        headers={"Content-Type": "application/json"},
        jwt_payload=SimpleNamespace(user_id=42, username="panel-user", is_node=False, node_uuid=None),
    )

    response = plugin.api_rotate_sso_secret(request)

    assert response.status_code == 400
    assert stored == []
