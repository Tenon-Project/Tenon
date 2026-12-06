from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
from uuid import UUID

import pytest


NOW = datetime(2026, 7, 13, 9, 0, tzinfo=timezone.utc)
OPERATION_ID = UUID("11111111-1111-4111-8111-111111111111")


class FakeBootstrapStore:
    def __init__(self):
        self.rows = {}
        self.updates = []

    def provider_ready(self):
        return any(row["state"] == "completed" for row in self.rows.values())

    def latest_bootstrap_operation(self):
        if not self.rows:
            return None
        return deepcopy(next(reversed(self.rows.values())))

    def get_bootstrap_operation_by_idempotency(self, idempotency_key):
        for row in self.rows.values():
            if row["idempotency_key"] == idempotency_key:
                return deepcopy(row)
        return None

    def create_bootstrap_operation(self, record):
        existing = self.get_bootstrap_operation_by_idempotency(record["idempotency_key"])
        if existing is not None:
            return existing, False
        row = {
            **deepcopy(record),
            "state": "queued",
            "attempts": 0,
            "error_code": "",
            "bootstrap_token_id": None,
            "service_password_secret_ref": "",
            "service_token_secret_ref": "",
            "service_token_id": None,
            "completed_at": None,
            "created_at": NOW,
            "updated_at": NOW,
        }
        self.rows[str(row["id"])] = row
        return deepcopy(row), True

    def get_bootstrap_operation(self, operation_id):
        row = self.rows.get(str(operation_id))
        return deepcopy(row) if row else None

    def claim_bootstrap_operation(self, operation_id, *, now):
        row = self.rows[str(operation_id)]
        if row["state"] == "completed":
            return deepcopy(row)
        row["state"] = "running"
        row["attempts"] += 1
        row["updated_at"] = now
        return deepcopy(row)

    def update_bootstrap_operation(self, operation_id, **changes):
        row = self.rows[str(operation_id)]
        row.update(deepcopy(changes))
        row["updated_at"] = NOW
        self.updates.append(deepcopy(changes))
        return deepcopy(row)


def test_bootstrap_request_seals_password_is_idempotent_and_returns_no_secret():
    from backend.services.bootstrap import ProviderBootstrapControlPlane

    store = FakeBootstrapStore()
    sealed = []
    deleted = []
    dispatched = []

    def store_secret(namespace, key, value, **kwargs):
        sealed.append((namespace, key, value, kwargs))
        return {"secret_ref": f"plugin-secret://scm-gitea/{namespace}/{key}"}

    service = ProviderBootstrapControlPlane(
        store=store,
        bootstrap_username="sm-bootstrap-admin",
        store_secret=store_secret,
        delete_secret=deleted.append,
        dispatch=dispatched.append,
        now=lambda: NOW,
        uuid4=lambda: OPERATION_ID,
    )

    result = service.request(
        requested_by_user_id=7,
        password="one-time-bootstrap-password-32",
        confirm="BOOTSTRAP",
        idempotency_key="bootstrap-install-0001",
    )
    duplicate = service.request(
        requested_by_user_id=7,
        password="must-not-be-sealed-on-idempotent-retry",
        confirm="BOOTSTRAP",
        idempotency_key="bootstrap-install-0001",
    )
    with pytest.raises(ValueError, match="already active"):
        service.request(
            requested_by_user_id=7,
            password="another-bootstrap-password-32",
            confirm="BOOTSTRAP",
            idempotency_key="bootstrap-install-0002",
        )

    assert result == duplicate
    assert result == {
        "operation_id": str(OPERATION_ID),
        "state": "queued",
        "ready": False,
        "attempts": 0,
        "error_code": "",
    }
    assert sealed == [(
        "bootstrap",
        f"admin-password-{OPERATION_ID.hex}",
        "one-time-bootstrap-password-32",
        {
            "expires_at": NOW.replace(day=14),
            "metadata": {
                "purpose": "gitea_provider_bootstrap_admin_password",
                "operation_id": str(OPERATION_ID),
            },
        },
    )]
    assert dispatched == [{"operation_id": str(OPERATION_ID)}]
    assert deleted == []
    assert "password" not in repr(result).lower()
    assert "plugin-secret" not in repr(result)


class FakeClient:
    def __init__(self, *, request_results=None, optional_results=None):
        self.request_results = dict(request_results or {})
        self.optional_results = dict(optional_results or {})
        self.calls = []

    def request(self, method, path, *, json=None, params=None):
        self.calls.append((method, path, deepcopy(json), deepcopy(params)))
        result = self.request_results[(method, path)]
        if isinstance(result, Exception):
            raise result
        return deepcopy(result)

    def get_optional(self, path):
        self.calls.append(("GET_OPTIONAL", path, None, None))
        result = self.optional_results[path]
        if isinstance(result, Exception):
            raise result
        return deepcopy(result)


def test_bootstrap_worker_persists_ids_revokes_bootstrap_and_promotes_service_secret():
    from backend.services.bootstrap import ProviderBootstrapWorker

    store = FakeBootstrapStore()
    temporary_ref = (
        f"plugin-secret://scm-gitea/bootstrap/service-token-{OPERATION_ID.hex}"
    )
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0001",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": (
            "plugin-secret://scm-gitea/bootstrap/admin-password-op"
        ),
        "bootstrap_token_id": None,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": "",
        "service_token_id": None,
        "service_token_name": "tenon-provider",
        "state": "queued",
        "attempts": 0,
        "error_code": "",
        "completed_at": None,
        "created_at": NOW,
        "updated_at": NOW,
    }
    admin_basic = FakeClient(request_results={
        ("GET", "/users/sm-bootstrap-admin/tokens"): [],
        ("POST", "/users/sm-bootstrap-admin/tokens"): {
            "id": 11,
            "name": "sm-bootstrap-1111111111114111",
            "sha1": "bootstrap-pat-plain",
            "scopes": ["all"],
        },
        ("DELETE", "/users/sm-bootstrap-admin/tokens/11"): None,
    })
    service_basic = FakeClient(request_results={
        ("GET", "/users/sm-scm-service/tokens"): [],
        ("POST", "/users/sm-scm-service/tokens"): {
            "id": 22,
            "name": "tenon-provider",
            "sha1": "service-pat-plain",
            "scopes": ["all"],
        },
    })
    bootstrap_token_client = FakeClient(
        request_results={
            ("POST", "/admin/users"): {"id": 41, "login": "sm-scm-service"},
            ("PATCH", "/admin/users/sm-scm-service"): {
                "id": 41,
                "login": "sm-scm-service",
                "is_admin": True,
            },
        },
        optional_results={"/users/sm-scm-service": None},
    )
    service_token_client = FakeClient(
        request_results={
            ("GET", "/user"): {
                "id": 41,
                "login": "sm-scm-service",
                "is_admin": True,
            },
            ("DELETE", "/admin/users/sm-bootstrap-admin"): None,
        },
        optional_results={"/users/sm-bootstrap-admin": None},
    )
    secrets = {
        "plugin-secret://scm-gitea/bootstrap/admin-password-op": "admin-password",
    }
    stored = []
    deleted = []

    def store_secret(namespace, key, value, **kwargs):
        ref = f"plugin-secret://scm-gitea/{namespace}/{key}"
        secrets[ref] = value
        stored.append((namespace, key, value, kwargs))
        return {"secret_ref": ref}

    def resolve_secret(ref):
        return secrets[ref]

    def delete_secret(ref):
        deleted.append(ref)
        secrets.pop(ref, None)

    def basic_client(username, password):
        assert password in {"admin-password", "service-password-rotated"}
        return admin_basic if username == "sm-bootstrap-admin" else service_basic

    def token_client(token):
        if token == "bootstrap-pat-plain":
            return bootstrap_token_client
        if token == "service-pat-plain":
            return service_token_client
        raise AssertionError("unexpected token")

    result = ProviderBootstrapWorker(
        store=store,
        basic_client_factory=basic_client,
        token_client_factory=token_client,
        resolve_secret=resolve_secret,
        store_secret=store_secret,
        delete_secret=delete_secret,
        final_secret_namespace="service",
        final_secret_key="gitea-service-token",
        password_factory=lambda: "service-password-rotated",
        now=lambda: NOW,
    ).process(str(OPERATION_ID))

    assert result == {
        "operation_id": str(OPERATION_ID),
        "state": "completed",
        "ready": True,
        "attempts": 1,
        "error_code": "",
    }
    assert any(update.get("bootstrap_token_id") == 11 for update in store.updates)
    assert any(update.get("service_token_id") == 22 for update in store.updates)
    assert store.rows[str(OPERATION_ID)]["bootstrap_token_name"] == (
        "sm-bootstrap-1111111111114111"
    )
    assert store.rows[str(OPERATION_ID)]["service_token_name"] == (
        "tenon-provider"
    )
    assert secrets["plugin-secret://scm-gitea/service/gitea-service-token"] == (
        "service-pat-plain"
    )
    assert ("DELETE", "/users/sm-bootstrap-admin/tokens/11", None, None) in (
        admin_basic.calls
    )
    assert (
        "DELETE",
        "/admin/users/sm-bootstrap-admin",
        None,
        None,
    ) in service_token_client.calls
    assert "bootstrap-pat-plain" not in repr(result)
    assert "service-pat-plain" not in repr(result)
    assert all("pat-plain" not in repr(update) for update in store.updates)
    assert "plugin-secret://scm-gitea/bootstrap/admin-password-op" in deleted
    assert store.rows[str(OPERATION_ID)]["state"] == "completed"
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == temporary_ref
    assert temporary_ref in secrets


def test_bootstrap_cleanup_failure_stays_not_ready_and_reconcile_completes():
    from backend.services.bootstrap import ProviderBootstrapWorker

    temporary_ref = "plugin-secret://scm-gitea/bootstrap/service-token-op"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0002",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": temporary_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "state": "cleanup_pending",
        "attempts": 0,
        "error_code": "",
        "completed_at": None,
        "created_at": NOW,
        "updated_at": NOW,
    }
    failing = FakeClient(
        request_results={
            ("GET", "/user"): {
                "login": "sm-scm-service",
                "is_admin": True,
            },
            ("DELETE", "/admin/users/sm-bootstrap-admin"): RuntimeError("down"),
        },
    )
    healthy = FakeClient(
        request_results={
            ("GET", "/user"): {
                "login": "sm-scm-service",
                "is_admin": True,
            },
            ("DELETE", "/admin/users/sm-bootstrap-admin"): None,
        },
        optional_results={"/users/sm-bootstrap-admin": None},
    )
    clients = iter((failing, healthy))
    secrets = {temporary_ref: "service-pat-plain"}
    final_stores = []

    def store_secret(namespace, key, value, **kwargs):
        final_stores.append((namespace, key, value, kwargs))
        ref = f"plugin-secret://scm-gitea/{namespace}/{key}"
        secrets[ref] = value
        return {"secret_ref": ref}

    def delete_secret(ref):
        secrets.pop(ref, None)

    worker = ProviderBootstrapWorker(
        store=store,
        basic_client_factory=lambda *args: (_ for _ in ()).throw(
            AssertionError("Basic auth must not be reused after service token creation")
        ),
        token_client_factory=lambda token: next(clients),
        resolve_secret=lambda ref: secrets[ref],
        store_secret=store_secret,
        delete_secret=delete_secret,
        final_secret_namespace="service",
        final_secret_key="gitea-service-token",
        now=lambda: NOW,
    )

    first = worker.process(str(OPERATION_ID))
    second = worker.process(str(OPERATION_ID))

    assert first["state"] == "cleanup_pending"
    assert first["ready"] is False
    assert first["error_code"] == "bootstrap_cleanup_failed"
    assert final_stores == [(
        "service",
        "gitea-service-token",
        "service-pat-plain",
        {
            "metadata": {
                "purpose": "gitea_provider_service_token",
                "bootstrap_operation_id": str(OPERATION_ID),
                "gitea_token_id": 22,
                "gitea_token_name": "tenon-provider",
            },
        },
    )]
    assert second["state"] == "completed"
    assert second["ready"] is True
    assert store.provider_ready() is True


def test_service_token_prefers_named_secret_and_cleans_completed_bootstrap_fallback(monkeypatch):
    import backend

    temporary_ref = "plugin-secret://scm-gitea/bootstrap/service-token-op"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0003",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": temporary_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "state": "completed",
        "attempts": 1,
        "error_code": "",
        "completed_at": NOW,
        "created_at": NOW,
        "updated_at": NOW,
    }
    deleted = []

    class SecretValue:
        def __init__(self, value):
            self.value = value

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_data_repository", lambda: store)
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: {
            "service_secret_namespace": "service",
            "service_secret_key": "gitea-service-token",
        }.get(key, default),
    )
    monkeypatch.setattr(
        plugin,
        "host_resolve_secret",
        lambda namespace, key: SecretValue("named-service-token"),
    )
    monkeypatch.setattr(
        plugin,
        "_resolve_plugin_secret_ref",
        lambda ref: (_ for _ in ()).throw(AssertionError("must not use fallback secret")),
    )
    monkeypatch.setattr(
        plugin,
        "_delete_plugin_secret_ref",
        lambda ref: deleted.append(ref),
    )
    monkeypatch.setattr(
        plugin,
        "host_store_secret",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("named secret already exists; must not repair")
        ),
    )

    token = plugin._service_token()

    assert token == "named-service-token"
    assert deleted == [temporary_ref]
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == ""


def test_service_token_does_not_delete_named_secret_when_bootstrap_ref_is_named_secret(
    monkeypatch,
):
    import backend

    named_ref = "plugin-secret://scm-gitea/service/gitea-service-token"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0005",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "state": "completed",
        "service_token_secret_ref": named_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "attempts": 1,
        "error_code": "",
        "completed_at": NOW,
        "created_at": NOW,
        "updated_at": NOW,
    }
    class SecretValue:
        def __init__(self, value):
            self.value = value

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_data_repository", lambda: store)
    monkeypatch.setattr(plugin, "get_setting", lambda key, default=None: default)
    monkeypatch.setattr(
        plugin,
        "host_resolve_secret",
        lambda namespace, key: SecretValue("named-token"),
    )
    deleted = []
    monkeypatch.setattr(plugin, "_delete_plugin_secret_ref", deleted.append)

    assert plugin._service_token() == "named-token"
    assert deleted == []
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == named_ref


def test_service_token_repairs_named_secret_from_completed_bootstrap_fallback(monkeypatch):
    import backend

    temporary_ref = "plugin-secret://scm-gitea/bootstrap/service-token-op"
    store = FakeBootstrapStore()
    store.rows[str(OPERATION_ID)] = {
        "id": OPERATION_ID,
        "idempotency_key": "bootstrap-install-0004",
        "requested_by_user_id": 7,
        "bootstrap_username": "sm-bootstrap-admin",
        "bootstrap_password_secret_ref": "",
        "bootstrap_token_id": 11,
        "bootstrap_token_name": "sm-bootstrap-1111111111114111",
        "service_username": "sm-scm-service",
        "service_password_secret_ref": "",
        "service_token_secret_ref": temporary_ref,
        "service_token_id": 22,
        "service_token_name": "tenon-provider",
        "state": "completed",
        "attempts": 1,
        "error_code": "",
        "completed_at": NOW,
        "created_at": NOW,
        "updated_at": NOW,
    }
    deleted = []
    stored = []

    class SecretValue:
        def __init__(self, value):
            self.value = value

    named_secret = {}
    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_data_repository", lambda: store)
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: {
            "service_secret_namespace": "service",
            "service_secret_key": "gitea-service-token",
        }.get(key, default),
    )

    def resolve_secret(namespace, key):
        secret_key = (namespace, key)
        if secret_key not in named_secret:
            raise KeyError("secret not found")
        return SecretValue(named_secret[secret_key])

    monkeypatch.setattr(plugin, "host_resolve_secret", resolve_secret)
    monkeypatch.setattr(plugin, "_resolve_plugin_secret_ref", lambda ref: "temporary-service-token")
    monkeypatch.setattr(plugin, "_delete_plugin_secret_ref", lambda ref: deleted.append(ref))

    def store_secret(namespace, key, value, **kwargs):
        named_secret[(namespace, key)] = value
        stored.append((namespace, key, value, kwargs))
        return {"secret_ref": f"plugin-secret://scm-gitea/{namespace}/{key}"}

    monkeypatch.setattr(plugin, "host_store_secret", store_secret)

    token = plugin._service_token()

    assert token == "temporary-service-token"
    assert named_secret[("service", "gitea-service-token")] == "temporary-service-token"
    assert stored == [(
        "service",
        "gitea-service-token",
        "temporary-service-token",
        {
            "metadata": {
                "purpose": "gitea_provider_service_token_repair",
                "bootstrap_operation_id": str(OPERATION_ID),
                "gitea_token_id": 22,
                "gitea_token_name": "tenon-provider",
            },
        },
    )]
    assert deleted == [temporary_ref]
    assert store.rows[str(OPERATION_ID)]["service_token_secret_ref"] == ""
