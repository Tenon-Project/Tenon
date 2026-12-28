"""scm-gitea 插件 OAuth 授权测试：共享应用、PKCE 流程与回调处理。"""

from __future__ import annotations

import hashlib
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs, urlsplit

import pytest


NOW = datetime(2026, 7, 13, 3, 0, tzinfo=timezone.utc)
STATE = "s" * 40


class FakeStore:
    """测试替身：记录 OAuth 授权状态与用户授权。"""

    def __init__(self):
        """初始化状态表与授权表。"""
        self.states = {}
        self.grants = {}

    def create_oauth_authorization_state(self, record):
        """创建授权状态，并将同用户未消费旧状态标记为已消费。"""
        for row in self.states.values():
            if row["user_id"] == record["user_id"] and row["consumed_at"] is None:
                row["consumed_at"] = NOW
        self.states[record["state_hash"]] = dict(record)
        return dict(record)

    def consume_oauth_authorization_state(self, state_hash, *, now):
        """消费授权状态；缺失、已消费或过期时抛出权限错误。"""
        row = self.states.get(state_hash)
        if not row or row["consumed_at"] is not None or row["expires_at"] <= now:
            raise PermissionError("OAuth authorization state is invalid")
        row["consumed_at"] = now
        return dict(row)

    def replace_oauth_user_grant(self, record):
        """替换用户授权并递增版本，返回新授权与旧刷新密钥引用。"""
        old = self.grants.get(record["user_id"])
        version = int(old["version"]) + 1 if old else 1
        stored = {**record, "version": version}
        self.grants[record["user_id"]] = stored
        return {
            "grant": dict(stored),
            "old_refresh_secret_ref": old["refresh_secret_ref"] if old else "",
        }

    def get_oauth_user_grant(self, user_id):
        """按用户 ID 返回授权记录副本，不存在时返回 None。"""
        row = self.grants.get(user_id)
        return dict(row) if row else None


def test_shared_application_initializer_creates_confidential_app_and_seals_secret():
    """验证共享应用初始化器创建机密应用并封存客户端密钥。"""
    from backend.services.oauth import SharedOAuthApplicationService

    calls = []
    secrets = []
    settings = {}

    class Client:
        """测试替身：模拟 Gitea OAuth 应用 API。"""

        def request(self, method, path, *, json=None, params=None):
            """记录调用并返回预置的应用列表或创建结果。"""
            calls.append((method, path, json, params))
            if method == "GET":
                return []
            return {
                "id": 17,
                "name": "Tenon Workspace Git",
                "client_id": "client-17",
                "client_secret": "do-not-return",
                "confidential_client": True,
                "redirect_uris": ["https://panel.example.com/api/plugins/scm-gitea/oauth/callback"],
            }

    result = SharedOAuthApplicationService(
        client=Client(),
        get_client_id=lambda: settings.get("oauth_client_id", ""),
        resolve_client_secret=lambda: "",
        store_client_secret=lambda value: secrets.append(value) or "plugin-secret://scm-gitea/oauth/shared-client-secret",
        set_client_id=lambda value: settings.__setitem__("oauth_client_id", value),
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
    ).ensure()

    assert calls == [
        ("GET", "/user/applications/oauth2", None, {"page": 1, "limit": 50}),
        (
            "POST",
            "/user/applications/oauth2",
            {
                "name": "Tenon Workspace Git",
                "confidential_client": True,
                "skip_secondary_authorization": False,
                "redirect_uris": ["https://panel.example.com/api/plugins/scm-gitea/oauth/callback"],
            },
            None,
        ),
    ]
    assert secrets == ["do-not-return"]
    assert settings == {"oauth_client_id": "client-17"}
    assert result == {"configured": True, "client_id": "client-17", "application_id": 17, "created": True}
    assert "client_secret" not in result


def test_authorization_begin_persists_only_state_hash_and_pkce_secret_reference():
    """验证授权开始仅持久化状态哈希与 PKCE 密钥引用。"""
    from backend.services.oauth import OAuthAuthorizationService

    store = FakeStore()
    sealed = []
    service = OAuthAuthorizationService(
        store=store,
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com/",
        store_pkce_secret=lambda key, value: sealed.append((key, value)) or f"plugin-secret://scm-gitea/oauth-pkce/{key}",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: {},
        now=lambda: NOW,
        token_urlsafe=lambda size: STATE if size == 32 else "v" * 64,
    )

    result = service.begin(user_id=42)

    assert result["authorized"] is False
    query = parse_qs(urlsplit(result["authorization_url"]).query)
    assert urlsplit(result["authorization_url"]).path == "/login/oauth/authorize"
    assert query == {
        "response_type": ["code"],
        "client_id": ["client-17"],
        "redirect_uri": ["https://panel.example.com/api/plugins/scm-gitea/oauth/callback"],
        "state": [STATE],
        "scope": ["write:repository"],
        "code_challenge_method": ["S256"],
        "code_challenge": [result["code_challenge"]],
    }
    state_hash = hashlib.sha256(STATE.encode()).hexdigest()
    assert set(store.states) == {state_hash}
    row = store.states[state_hash]
    assert row["user_id"] == 42
    assert row["scope"] == "write:repository"
    assert row["expires_at"] == NOW + timedelta(minutes=10)
    assert row["consumed_at"] is None
    assert STATE not in repr(row)
    assert sealed == [(f"state-{state_hash[:16]}", "v" * 64)]
    assert "v" * 64 not in repr(row)


def test_authorization_begin_reuses_active_grant_without_redirect_or_new_pkce_state():
    """验证授权开始复用有效授权，不跳转也不生成新 PKCE 状态。"""
    from backend.services.oauth import OAuthAuthorizationService

    store = FakeStore()
    store.grants[42] = {
        "user_id": 42,
        "scope": "write:repository",
        "refresh_secret_ref": "plugin-secret://scm-gitea/oauth-refresh/user-42-v1",
        "state": "active",
        "version": 3,
        "expires_at": (NOW + timedelta(hours=12)).isoformat(),
    }
    sealed = []
    service = OAuthAuthorizationService(
        store=store,
        client_id_provider=lambda: pytest.fail("client id must not be read for an active grant"),
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com/",
        store_pkce_secret=lambda key, value: sealed.append((key, value)) or "unused",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: pytest.fail("OAuth code exchange must not run"),
        now=lambda: NOW,
        token_urlsafe=lambda size: pytest.fail("new PKCE state must not be generated"),
    )

    assert service.begin(user_id=42) == {
        "authorized": True,
        "user_id": 42,
        "scope": "write:repository",
        "version": 3,
    }
    assert sealed == []


@pytest.mark.parametrize(
    "changes",
    [
        {"state": "revoked"},
        {"expires_at": NOW},
        {"scope": "read:repository"},
    ],
)
def test_authorization_begin_restarts_flow_when_grant_is_not_sufficient(changes):
    """验证授权不足时授权开始重新发起流程。"""
    from backend.services.oauth import OAuthAuthorizationService

    store = FakeStore()
    store.grants[42] = {
        "user_id": 42,
        "scope": "write:repository",
        "refresh_secret_ref": "plugin-secret://scm-gitea/oauth-refresh/user-42-v1",
        "state": "active",
        "version": 3,
        "expires_at": NOW + timedelta(hours=12),
    }
    store.grants[42].update(changes)
    service = OAuthAuthorizationService(
        store=store,
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com/",
        store_pkce_secret=lambda key, value: f"plugin-secret://scm-gitea/oauth-pkce/{key}",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: {},
        now=lambda: NOW,
        token_urlsafe=lambda size: STATE if size == 32 else "v" * 64,
    )

    result = service.begin(user_id=42)

    assert result["authorized"] is False
    assert "authorization_url" in result


def test_authorization_begin_accepts_https_public_url_without_trailing_slash():
    """验证授权开始接受无尾斜杠的 HTTPS 公共 URL。"""
    from backend.services.oauth import OAuthAuthorizationService

    service = OAuthAuthorizationService(
        store=FakeStore(),
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com",
        store_pkce_secret=lambda key, value: f"plugin-secret://scm-gitea/oauth-pkce/{key}",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: {},
        now=lambda: NOW,
        token_urlsafe=lambda size: STATE if size == 32 else "v" * 64,
    )

    result = service.begin(user_id=42)

    assert urlsplit(result["authorization_url"]).path == "/login/oauth/authorize"


def test_authorization_begin_supports_panel_gitea_base_path():
    """验证授权开始支持面板侧 Gitea 基础路径。"""
    from backend.services.oauth import OAuthAuthorizationService

    service = OAuthAuthorizationService(
        store=FakeStore(),
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://panel.example.com/panel/plugins/training/gitea",
        store_pkce_secret=lambda key, value: f"plugin-secret://scm-gitea/oauth-pkce/{key}",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: {},
        now=lambda: NOW,
        token_urlsafe=lambda size: STATE if size == 32 else "v" * 64,
    )

    result = service.begin(user_id=42)

    assert urlsplit(result["authorization_url"]).path == (
        "/panel/plugins/training/gitea/login/oauth/authorize"
    )


def test_authorization_begin_accepts_local_http_callback_and_public_url():
    """验证授权开始接受本地 HTTP 回调与公共 URL。"""
    from backend.services.oauth import OAuthAuthorizationService

    service = OAuthAuthorizationService(
        store=FakeStore(),
        client_id_provider=lambda: "client-17",
        callback_url="http://localhost:18080/api/plugins/scm-gitea/oauth/callback",
        public_url="http://127.0.0.1/",
        store_pkce_secret=lambda key, value: f"plugin-secret://scm-gitea/oauth-pkce/{key}",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: {},
        now=lambda: NOW,
        token_urlsafe=lambda size: STATE if size == 32 else "v" * 64,
    )

    result = service.begin(user_id=42)

    assert result["authorization_url"].startswith("http://127.0.0.1/login/oauth/authorize?")
    assert parse_qs(urlsplit(result["authorization_url"]).query)["redirect_uri"] == [
        "http://localhost:18080/api/plugins/scm-gitea/oauth/callback"
    ]


def test_authorization_begin_accepts_reserved_localhost_subdomain_callback():
    """验证授权开始接受保留的 localhost 子域名回调。"""
    from backend.services.oauth import OAuthAuthorizationService

    callback_url = (
        "http://workspace-0123456789ab.localhost:18080/"
        "api/plugins/scm-gitea/oauth/callback"
    )
    service = OAuthAuthorizationService(
        store=FakeStore(),
        client_id_provider=lambda: "client-17",
        callback_url=callback_url,
        public_url="http://workspace-0123456789ab.localhost/",
        store_pkce_secret=lambda key, value: f"plugin-secret://scm-gitea/oauth-pkce/{key}",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: {},
        now=lambda: NOW,
        token_urlsafe=lambda size: STATE if size == 32 else "v" * 64,
    )

    result = service.begin(user_id=42)

    assert parse_qs(urlsplit(result["authorization_url"]).query)["redirect_uri"] == [
        callback_url
    ]


def test_authorization_begin_rejects_remote_http_urls():
    """验证授权开始拒绝远程 HTTP URL。"""
    from backend.services.oauth import OAuthAuthorizationService

    with pytest.raises(ValueError, match="localhost/loopback"):
        OAuthAuthorizationService(
            store=FakeStore(),
            client_id_provider=lambda: "client-17",
            callback_url="http://panel.example.com/api/plugins/scm-gitea/oauth/callback",
            public_url="https://git.example.com/",
            store_pkce_secret=lambda key, value: "unused",
            resolve_secret=lambda ref: "unused",
            store_refresh_secret=lambda key, value: "unused",
            delete_secret=lambda ref: None,
            exchange_code=lambda payload: {},
        )


def test_authorization_callback_consumes_state_and_rotates_only_refresh_secret():
    """验证回调消费状态并仅轮转刷新密钥，访问令牌不落库。"""
    from backend.services.oauth import OAuthAuthorizationService

    store = FakeStore()
    state_hash = hashlib.sha256(STATE.encode()).hexdigest()
    store.states[state_hash] = {
        "state_hash": state_hash,
        "user_id": 42,
        "scope": "write:repository",
        "code_verifier_secret_ref": "plugin-secret://scm-gitea/oauth-pkce/state-a",
        "expires_at": NOW + timedelta(minutes=5),
        "consumed_at": None,
    }
    store.grants[42] = {
        "user_id": 42,
        "scope": "write:repository",
        "refresh_secret_ref": "plugin-secret://scm-gitea/oauth-refresh/user-42-v1",
        "version": 1,
    }
    sealed = []
    deleted = []
    exchanged = []
    service = OAuthAuthorizationService(
        store=store,
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com/",
        store_pkce_secret=lambda key, value: "unused",
        resolve_secret=lambda ref: "v" * 64,
        store_refresh_secret=lambda key, value: sealed.append((key, value)) or f"plugin-secret://scm-gitea/oauth-refresh/{key}",
        delete_secret=deleted.append,
        exchange_code=lambda payload: exchanged.append(payload) or {
            "access_token": "access-must-not-persist",
            "refresh_token": "refresh-2",
            "token_type": "Bearer",
            "expires_in": 600,
        },
        now=lambda: NOW,
    )

    result = service.complete(state=STATE, code="one-time-code")

    assert exchanged == [{
        "grant_type": "authorization_code",
        "client_id": "client-17",
        "redirect_uri": "https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        "code": "one-time-code",
        "code_verifier": "v" * 64,
    }]
    assert sealed == [("user-42-v2", "refresh-2")]
    assert set(deleted) == {
        "plugin-secret://scm-gitea/oauth-pkce/state-a",
        "plugin-secret://scm-gitea/oauth-refresh/user-42-v1",
    }
    assert len(deleted) == 2
    assert result == {"authorized": True, "user_id": 42, "scope": "write:repository", "version": 2}
    assert "access-must-not-persist" not in repr(store.grants)
    with pytest.raises(PermissionError, match="state"):
        service.complete(state=STATE, code="replay")


def test_authorization_callback_rejects_missing_consumed_state_without_server_error():
    """验证回调拒绝缺失或已消费的状态且不产生服务器错误。"""
    from backend.services.oauth import OAuthAuthorizationService

    store = FakeStore()
    store.consume_oauth_authorization_state = lambda _state_hash, *, now: None
    service = OAuthAuthorizationService(
        store=store,
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com/",
        store_pkce_secret=lambda key, value: "unused",
        resolve_secret=lambda ref: pytest.fail("PKCE secret must not be resolved"),
        store_refresh_secret=lambda key, value: pytest.fail("refresh secret must not be stored"),
        delete_secret=lambda ref: pytest.fail("secret must not be deleted"),
        exchange_code=lambda payload: pytest.fail("OAuth code exchange must not run"),
        now=lambda: NOW,
    )

    with pytest.raises(PermissionError, match="state"):
        service.complete(state=STATE, code="replay")


def test_authorization_callback_rejects_oauth_error_after_consuming_state():
    """验证回调在消费状态后拒绝 OAuth 错误响应并清理状态密钥。"""
    from backend.services.oauth import OAuthAuthorizationService

    store = FakeStore()
    state_hash = hashlib.sha256(STATE.encode()).hexdigest()
    store.states[state_hash] = {
        "state_hash": state_hash,
        "user_id": 42,
        "scope": "write:repository",
        "code_verifier_secret_ref": "plugin-secret://scm-gitea/oauth-pkce/state-a",
        "expires_at": NOW + timedelta(minutes=5),
        "consumed_at": None,
    }
    deleted = []
    service = OAuthAuthorizationService(
        store=store,
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com/",
        store_pkce_secret=lambda key, value: "unused",
        resolve_secret=lambda ref: "unused",
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=deleted.append,
        exchange_code=lambda payload: pytest.fail("code exchange must not run"),
        now=lambda: NOW,
    )

    with pytest.raises(PermissionError, match="access_denied"):
        service.complete(state=STATE, error="access_denied")
    assert deleted == ["plugin-secret://scm-gitea/oauth-pkce/state-a"]
    assert store.states[state_hash]["consumed_at"] == NOW


def test_authorization_callback_rejects_token_response_with_wrong_ttl():
    """R34：token response 的 expires_in 必须为 600 秒，拒绝 Gitea 默认 3600。"""
    from backend.services.oauth import OAuthAuthorizationService

    store = FakeStore()
    state_hash = hashlib.sha256(STATE.encode()).hexdigest()
    store.states[state_hash] = {
        "state_hash": state_hash,
        "user_id": 42,
        "scope": "write:repository",
        "code_verifier_secret_ref": "plugin-secret://scm-gitea/oauth-pkce/state-a",
        "expires_at": NOW + timedelta(minutes=5),
        "consumed_at": None,
    }
    service = OAuthAuthorizationService(
        store=store,
        client_id_provider=lambda: "client-17",
        callback_url="https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        public_url="https://git.example.com/",
        store_pkce_secret=lambda key, value: "unused",
        resolve_secret=lambda ref: "v" * 64,
        store_refresh_secret=lambda key, value: "unused",
        delete_secret=lambda ref: None,
        exchange_code=lambda payload: {
            "access_token": "access-token",
            "refresh_token": "refresh-token",
            "token_type": "Bearer",
            "expires_in": 3600,
        },
        now=lambda: NOW,
    )

    with pytest.raises(RuntimeError, match="violates the platform TTL contract"):
        service.complete(state=STATE, code="one-time-code")
