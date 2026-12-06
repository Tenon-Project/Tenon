from __future__ import annotations

import hashlib
import threading
import time
from datetime import datetime, timedelta, timezone

import pytest


PROJECT_ID = "123e4567-e89b-12d3-a456-426614174000"
WORKSPACE_ID = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa"
REPOSITORY_ID = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"


class FakeStore:
    def __init__(self):
        self.repository = {
            "owner_plugin_id": "consumer-plugin",
            "project_id": PROJECT_ID,
            "code_repository_id": REPOSITORY_ID,
            "state": "active",
        }
        self.oauth_grant = {
            "user_id": 42,
            "state": "active",
            "scope": "write:repository",
            "refresh_secret_ref": "secret://oauth/user-42-v1",
            "version": 1,
            "expires_at": datetime(2026, 7, 13, 13, 0, tzinfo=timezone.utc),
        }
        self.saved_oauth_grant = None
        self.saved_credential = None
        self.credential = None

    def get_repository_binding(self, repository_id):
        if str(repository_id) == REPOSITORY_ID:
            return dict(self.repository)
        return None

    def get_oauth_user_grant(self, user_id):
        if int(user_id) == 42:
            return dict(self.oauth_grant)
        return None

    def rotate_oauth_user_grant(self, user_id, *, expected_version, changes):
        assert int(user_id) == 42
        assert expected_version == 1
        self.saved_oauth_grant = dict(changes)
        return {**self.oauth_grant, **changes}

    def create_credential_grant(self, record):
        self.saved_credential = dict(record)
        return {"id": "cccccccc-cccc-cccc-cccc-cccccccccccc", **record}

    def get_credential_grant(self, grant_id):
        return dict(self.credential) if self.credential else None


class FakeRefreshLock:
    def __init__(self):
        self._lock = threading.Lock()

    def add(self, *, key, value, ttl_seconds):
        assert key.fields == {"user_id": 42}
        assert value == "1"
        assert ttl_seconds == 30
        return self._lock.acquire(blocking=False)

    def delete(self, *, key):
        assert key.fields == {"user_id": 42}
        self._lock.release()


class LostRefreshLock:
    """模拟 Redis 丢失 refresh lock 后的无状态锁命名空间。"""

    def __init__(self):
        self.add_calls = 0

    def add(self, *, key, value, ttl_seconds):
        assert key.fields == {"user_id": 42}
        assert value == "1"
        assert ttl_seconds == 30
        self.add_calls += 1
        return True

    def delete(self, *, key):
        assert key.fields == {"user_id": 42}


class ConcurrentStore(FakeStore):
    def rotate_oauth_user_grant(self, user_id, *, expected_version, changes):
        assert int(user_id) == 42
        assert expected_version == int(self.oauth_grant["version"])
        self.oauth_grant = {**self.oauth_grant, **changes}
        self.saved_oauth_grant = dict(changes)
        return dict(self.oauth_grant)


def _payload(**changes):
    value = {
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "workspace_id": WORKSPACE_ID,
        "repository_ids": [REPOSITORY_ID],
        "scope": "write:repository",
        "fencing_epoch": 7,
    }
    value.update(changes)
    return value


def test_issue_rotates_refresh_secret_and_persists_only_access_token_hash():
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    stored = []
    deleted = []
    exchanged = []

    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: stored.append((key, value)) or f"secret://oauth/{key}",
        delete_secret=lambda ref: deleted.append(ref),
        exchange_refresh=lambda refresh, scope: exchanged.append((refresh, scope)) or {
            "access_token": "access-token-value",
            "refresh_token": "refresh-v2",
            "token_type": "bearer",
            "expires_in": 600,
        },
        now=lambda: now,
        audit=lambda *args: None,
    )

    result = service.issue(_payload())

    assert result == {
        "grant_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "username": "sm-u-42",
        "password": "access-token-value",
        "grant_kind": "oauth_shared",
        "scope": "write:repository",
        "expires_at": now + timedelta(seconds=600),
        "residual_until": None,
    }
    assert exchanged == [("refresh-v1", "write:repository")]
    assert stored == [("user-42-v2", "refresh-v2")]
    assert deleted == ["secret://oauth/user-42-v1"]
    assert store.saved_oauth_grant["refresh_secret_ref"] == "secret://oauth/user-42-v2"
    assert store.saved_credential["token_hash"] == hashlib.sha256(b"access-token-value").hexdigest()
    assert store.saved_credential["token_hash_prefix"] == hashlib.sha256(b"access-token-value").hexdigest()[:16]
    assert "access_token" not in store.saved_credential
    assert "password" not in store.saved_credential


def test_concurrent_issue_requests_serialize_oauth_refresh():
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = ConcurrentStore()
    refresh_lock = FakeRefreshLock()
    active = 0
    max_active = 0
    counter_lock = threading.Lock()
    exchange_count = 0

    def exchange(_refresh, _scope):
        nonlocal active, max_active, exchange_count
        with counter_lock:
            active += 1
            exchange_count += 1
            max_active = max(max_active, active)
            current = exchange_count
        time.sleep(0.02)
        with counter_lock:
            active -= 1
        return {
            "access_token": f"access-token-{current}",
            "refresh_token": f"refresh-{current + 1}",
            "token_type": "bearer",
            "expires_in": 600,
        }

    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=exchange,
        refresh_lock=refresh_lock,
        now=lambda: now,
        audit=lambda *args: None,
    )

    results = []
    errors = []

    def issue():
        try:
            results.append(service.issue(_payload()))
        except BaseException as exc:
            errors.append(exc)

    first = threading.Thread(target=issue)
    second = threading.Thread(target=issue)
    first.start()
    second.start()
    first.join(timeout=2)
    second.join(timeout=2)

    assert errors == []
    assert len(results) == 2
    assert exchange_count == 2
    assert max_active == 1


def test_retry_credential_issue_recovers_after_oauth_refresh_lock_loss():
    """cache 丢失后 retry_credential_issue 能重新签发，不依赖旧锁残留。"""
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = ConcurrentStore()
    refresh_lock = LostRefreshLock()
    exchanges = []
    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda _ref: "refresh-v1",
        store_secret=lambda key, _value: f"secret://oauth/{key}",
        delete_secret=lambda _ref: None,
        exchange_refresh=lambda _refresh, _scope: exchanges.append(1) or {
            "access_token": f"access-token-{len(exchanges)}",
            "refresh_token": f"refresh-{len(exchanges) + 1}",
            "token_type": "bearer",
            "expires_in": 600,
        },
        refresh_lock=refresh_lock,
        now=lambda: now,
        audit=lambda *args: None,
    )

    first = service.issue(_payload())
    second = service.issue(_payload())

    assert first["grant_id"] == second["grant_id"]
    assert len(exchanges) == 2
    assert refresh_lock.add_calls == 2


def test_issue_accepts_iso_expiry_returned_by_the_data_repository():
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    store.oauth_grant["expires_at"] = "2026-07-13T13:00:00Z"
    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {
            "access_token": "access-token-value",
            "refresh_token": "refresh-v2",
            "token_type": "bearer",
            "expires_in": 600,
        },
        now=lambda: now,
        audit=lambda *args: None,
    )

    assert service.issue(_payload())["expires_at"] == now + timedelta(seconds=600)


@pytest.mark.parametrize(
    "changes,error",
    [
        ({"extra": True}, "unknown fields"),
        ({"scope": "all"}, "scope is invalid"),
        ({"repository_ids": []}, "repository_ids is invalid"),
        ({"fencing_epoch": 0}, "fencing_epoch is invalid"),
    ],
)
def test_issue_rejects_unknown_or_overbroad_fields(changes, error):
    from backend.services.credential_control_plane import CredentialControlPlane

    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=FakeStore(),
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {},
        now=lambda: datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        audit=lambda *args: None,
    )

    with pytest.raises(ValueError, match=error):
        service.issue(_payload(**changes))


def test_issue_rejects_expired_oauth_grant():
    """R34：OAuth grant 已过期时拒绝签发凭据。"""
    from backend.services.credential_control_plane import (
        CredentialControlPlane,
        OAuthAuthorizationRequired,
    )

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    store.oauth_grant["expires_at"] = now - timedelta(seconds=1)
    exchanges = []
    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: exchanges.append((refresh, scope)),
        now=lambda: now,
        audit=lambda *args: None,
    )

    with pytest.raises(OAuthAuthorizationRequired, match="expired"):
        service.issue(_payload())
    assert exchanges == []


def test_issue_rejects_repository_owned_by_another_caller_before_token_exchange():
    from backend.services.credential_control_plane import CredentialControlPlane

    store = FakeStore()
    store.repository["owner_plugin_id"] = "another-plugin"
    exchanges = []
    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: exchanges.append(True),
        now=lambda: datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        audit=lambda *args: None,
    )

    with pytest.raises(PermissionError, match="another caller"):
        service.issue(_payload())
    assert exchanges == []


def test_issue_rejects_forged_nested_caller_identity():
    from backend.services.credential_control_plane import CredentialControlPlane

    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=FakeStore(),
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {},
        now=lambda: datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc),
        audit=lambda *args: None,
    )

    with pytest.raises(PermissionError, match="trusted caller"):
        service.issue(_payload(actor={
            "user_id": 42,
            "caller_plugin_id": "another-plugin",
        }))


def test_revoke_validates_owner_and_epoch_then_records_shared_oauth_residual():
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    store.credential = {
        "id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
            "owner_plugin_id": "consumer-plugin",
        "workspace_id": WORKSPACE_ID,
        "project_id": PROJECT_ID,
        "user_id": 42,
        "grant_kind": "oauth_shared",
        "fencing_epoch": 7,
        "expires_at": now + timedelta(seconds=450),
        "oauth_application_id": None,
        "revoked_at": None,
    }
    revocations = []
    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {},
        revoke_grant=lambda **kwargs: revocations.append(kwargs) or {
            **store.credential,
            "revoked_at": kwargs["now"],
            "residual_until": store.credential["expires_at"],
            "revoke_reason": kwargs["reason"],
        },
        now=lambda: now,
        audit=lambda *args: None,
    )

    result = service.revoke({
        "actor": {"user_id": 42},
        "project_id": PROJECT_ID,
        "workspace_id": WORKSPACE_ID,
        "grant_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
        "fencing_epoch": 7,
        "reason": "workspace_stopped",
    })

    assert result["revoked"] is True
    assert result["residual_until"] == now + timedelta(seconds=450)
    assert revocations[0]["grant_kind"] == "oauth_shared"


def test_revoke_rejects_stale_epoch_without_external_side_effect():
    from backend.services.credential_control_plane import CredentialControlPlane

    now = datetime(2026, 7, 13, 12, 0, tzinfo=timezone.utc)
    store = FakeStore()
    store.credential = {
        "id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
            "owner_plugin_id": "consumer-plugin",
        "workspace_id": WORKSPACE_ID,
        "project_id": PROJECT_ID,
        "user_id": 42,
        "grant_kind": "oauth_shared",
        "fencing_epoch": 8,
        "expires_at": now + timedelta(seconds=450),
        "oauth_application_id": None,
        "revoked_at": None,
    }
    revocations = []
    service = CredentialControlPlane(
        caller_plugin_id="consumer-plugin",
        store=store,
        resolve_secret=lambda ref: "refresh-v1",
        store_secret=lambda key, value: f"secret://oauth/{key}",
        delete_secret=lambda ref: None,
        exchange_refresh=lambda refresh, scope: {},
        revoke_grant=lambda **kwargs: revocations.append(kwargs),
        now=lambda: now,
        audit=lambda *args: None,
    )

    with pytest.raises(PermissionError, match="fencing epoch"):
        service.revoke({
            "actor": {"user_id": 42},
            "project_id": PROJECT_ID,
            "workspace_id": WORKSPACE_ID,
            "grant_id": "cccccccc-cccc-cccc-cccc-cccccccccccc",
            "fencing_epoch": 7,
            "reason": "workspace_stopped",
        })
    assert revocations == []
