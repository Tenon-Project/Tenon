"""scm-gitea 插件 OAuth/SSO HTTP 路由测试：边界、确认与令牌交换。"""

from __future__ import annotations

import json

from src.plugin_sdk.testing import FakeRequest
from src.plugin_sdk.request import PluginRequest, PluginRequestIdentity


def _json(response):
    """将响应内容解析为 JSON。"""
    return json.loads(response.content.decode("utf-8"))


def _request(*, method, path, data=None, query=None, user_id=0):
    """构造带假请求的插件请求对象。"""
    raw = FakeRequest(
        method=method,
        path=path,
        data=data or {},
        query_params=query or {},
        user_id=user_id,
    )
    return PluginRequest(
        raw=raw,
        method=method,
        identity=PluginRequestIdentity(user_id=user_id or None),
    )


def test_oauth_routes_enforce_admin_user_and_public_callback_boundaries():
    """验证 OAuth 路由的管理员、用户与公开回调权限边界。"""
    from backend import hooks
    from src.plugin_sdk.hook_registry import HookRegistry

    routes = {
        item["path"]: item
        for item in HookRegistry.to_manifest_dict(HookRegistry.collect(hooks))["api_routes"]
    }
    assert routes["oauth/application"]["methods"] == ["POST"]
    assert routes["oauth/application"]["required_permission"] == "plugin.scm-gitea.admin"
    assert routes["oauth/authorize"]["methods"] == ["POST"]
    assert routes["oauth/authorize"]["required_permission"] == "authenticated"
    assert routes["oauth/callback"]["methods"] == ["GET"]
    assert routes["oauth/callback"]["required_permission"] == "allowAny"


def test_oauth_begin_uses_authenticated_user_and_callback_is_no_store(monkeypatch):
    """验证授权开始使用已认证用户，回调响应禁止缓存。"""
    import backend

    calls = []

    class Service:
        """测试替身：记录授权开始与完成调用。"""

        def begin(self, *, user_id):
            """返回预置的授权跳转 URL。"""
            calls.append(("begin", user_id))
            return {"authorization_url": "https://git.example.com/login/oauth/authorize?a=1"}

        def complete(self, **query):
            """返回预置的授权完成结果。"""
            calls.append(("complete", query))
            return {"authorized": True, "user_id": 42, "scope": "write:repository", "version": 1}

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_oauth_authorization_service", lambda **kwargs: Service())
    monkeypatch.setattr(plugin, "write_audit", lambda *args, **kwargs: None)

    begin = plugin.api_begin_oauth_authorization(_request(
        method="POST",
        path="/oauth/authorize",
        data={"project_id": "123e4567-e89b-12d3-a456-426614174001"},
        user_id=42,
    ))
    callback = plugin.api_complete_oauth_authorization(_request(
        method="GET",
        path="/oauth/callback",
        query={"state": "s" * 40, "code": "code-1"},
        user_id=0,
    ))

    assert _json(begin)["data"]["authorization_url"].startswith("https://git.example.com/")
    assert _json(callback)["data"]["authorized"] is True
    assert callback["Cache-Control"] == "no-store, max-age=0"
    assert callback["Pragma"] == "no-cache"
    assert calls == [
        ("begin", 42),
        ("complete", {"state": "s" * 40, "code": "code-1", "error": ""}),
    ]


def test_oauth_begin_passes_project_id_to_the_project_gitea_endpoint(monkeypatch):
    """验证授权开始把项目 ID 传给项目级 Gitea 端点。"""
    import backend

    calls = []

    class Service:
        """测试替身：记录调用并返回项目级授权 URL。"""

        def begin(self, *, user_id):
            """返回指向项目级 Gitea 挂载的授权 URL。"""
            calls.append(user_id)
            return {
                "authorized": False,
                "authorization_url": "http://localhost/panel/plugins/training/"
                "123e4567-e89b-12d3-a456-426614174001/gitea/login/oauth/authorize?a=1",
            }

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_oauth_authorization_service", lambda **kwargs: calls.append(kwargs) or Service())

    response = plugin.api_begin_oauth_authorization(
        _request(
            method="POST",
            path="/oauth/authorize",
            data={"project_id": "123e4567-e89b-12d3-a456-426614174001"},
            user_id=42,
        )
    )

    assert response.status_code == 200
    assert calls == [{"project_id": "123e4567-e89b-12d3-a456-426614174001"}, 42]


def test_oauth_begin_allows_the_configured_gitea_mount_without_project_id(monkeypatch):
    """验证授权开始在没有项目 ID 时允许已配置的 Gitea 挂载。"""
    import backend

    plugin = backend.ScmGiteaPlugin()
    settings = {
        "public_url_style": "base_path",
        "public_url": "http://localhost",
        "public_base_path": "/panel/plugins/training",
    }
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: settings.get(key, default),
    )
    class Service:
        """测试替身：记录票据签发参数。"""

        def begin(self, *, user_id):
            """断言用户身份并返回已授权结果。"""
            assert user_id == 42
            return {"authorized": True, "authorization_url": "http://localhost/gitea/"}

    monkeypatch.setattr(plugin, "_oauth_authorization_service", lambda **kwargs: Service())

    response = plugin.api_begin_oauth_authorization(
        _request(method="POST", path="/oauth/authorize", data={}, user_id=42)
    )

    assert response.status_code == 200


def test_sso_ticket_allows_the_configured_gitea_mount_without_project_id(monkeypatch):
    """验证 SSO 票据在没有项目 ID 时允许已配置的 Gitea 挂载。"""
    import backend

    plugin = backend.ScmGiteaPlugin()
    settings = {
        "public_url_style": "base_path",
        "public_url": "http://localhost",
        "public_base_path": "/panel/plugins/training",
    }
    monkeypatch.setattr(
        plugin,
        "get_setting",
        lambda key, default=None: settings.get(key, default),
    )
    monkeypatch.setattr(plugin, "host_get_user_summary", lambda user_id: {
        "id": user_id,
        "email": "user@example.test",
    })
    issued = {}

    class Service:
        """测试替身：记录票据签发参数。"""

        def issue_ticket(self, **kwargs):
            """断言用户身份并记录签发参数。"""
            assert kwargs["user_id"] == 42
            issued.update(kwargs)
            return "ticket"

    monkeypatch.setattr(plugin, "_sso_service", lambda: Service())

    response = plugin.api_issue_sso_ticket(
        _request(method="POST", path="/sso-ticket", data={"next_path": "/"}, user_id=42)
    )

    assert response.status_code == 200
    assert _json(response)["data"]["post_url"] == "http://localhost/panel/plugins/training/_panel_sso"
    assert issued["next_path"] == "/panel/plugins/training/"


def test_sso_ticket_keeps_an_existing_project_gitea_path(monkeypatch):
    """验证 SSO 票据保留已有的项目级 Gitea 路径。"""
    import backend

    plugin = backend.ScmGiteaPlugin()
    project_id = "493984ac-5929-40ed-9ef2-524a4b4b3a54"
    public_path = f"/panel/plugins/training/{project_id}/gitea/"
    settings = {
        "public_url_style": "base_path",
        "public_url": "http://localhost",
        "public_base_path": "/panel/plugins/training",
    }
    monkeypatch.setattr(plugin, "get_setting", lambda key, default=None: settings.get(key, default))
    monkeypatch.setattr(plugin, "host_get_user_summary", lambda user_id: {
        "id": user_id,
        "email": "user@example.test",
    })
    issued = {}

    class Service:
        """测试替身：记录票据签发参数。"""

        def issue_ticket(self, **kwargs):
            """记录签发参数并返回票据。"""
            issued.update(kwargs)
            return "ticket"

    monkeypatch.setattr(plugin, "_sso_service", lambda: Service())

    response = plugin.api_issue_sso_ticket(
        _request(method="POST", path="/sso-ticket", data={"next_path": public_path}, user_id=42)
    )

    assert response.status_code == 200
    assert issued["next_path"] == public_path


def test_oauth_begin_and_callback_reject_unknown_fields(monkeypatch):
    """验证授权开始与回调拒绝未知字段。"""
    import backend

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(
        plugin,
        "_oauth_authorization_service",
        lambda: (_ for _ in ()).throw(AssertionError("service must not run")),
    )

    begin = plugin.api_begin_oauth_authorization(_request(
        method="POST",
        path="/oauth/authorize",
        data={"scope": "all"},
        user_id=42,
    ))
    callback = plugin.api_complete_oauth_authorization(_request(
        method="GET",
        path="/oauth/callback",
        query={"state": "s" * 40, "code": "code-1", "next": "https://evil.invalid"},
        user_id=0,
    ))

    assert begin.status_code == 400
    assert callback.status_code == 400


def test_oauth_application_initialization_requires_explicit_confirmation(monkeypatch):
    """验证 OAuth 应用初始化需要显式确认。"""
    import backend

    calls = []

    class Initializer:
        """测试替身：记录初始化调用。"""

        def ensure(self):
            """返回预置的共享应用初始化结果。"""
            calls.append(True)
            return {"configured": True, "client_id": "client-17", "application_id": 17, "created": True}

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "_shared_oauth_application_service", lambda: Initializer())
    monkeypatch.setattr(plugin, "write_audit", lambda *args, **kwargs: None)
    rejected = plugin.api_initialize_oauth_application(_request(
        method="POST",
        path="/oauth/application",
        data={},
        user_id=1,
    ))
    accepted = plugin.api_initialize_oauth_application(_request(
        method="POST",
        path="/oauth/application",
        data={"confirm": "INITIALIZE"},
        user_id=1,
    ))

    assert rejected.status_code == 400
    assert _json(accepted)["data"]["client_id"] == "client-17"
    assert calls == [True]


def test_authorization_code_exchange_uses_fixed_internal_token_endpoint(monkeypatch):
    """验证授权码交换使用固定的内部令牌端点。"""
    import backend

    requests = []

    class Response:
        """测试替身：模拟 HTTP 响应。"""

        status_code = 200

        @staticmethod
        def json():
            """返回预置的令牌响应体。"""
            return {
                "access_token": "access-1",
                "refresh_token": "refresh-1",
                "token_type": "bearer",
                "expires_in": 600,
            }

    plugin = backend.ScmGiteaPlugin()
    monkeypatch.setattr(plugin, "http_request", lambda *args, **kwargs: requests.append((args, kwargs)) or Response())
    monkeypatch.setattr(plugin, "get_setting", lambda key, default=None: {
        "oauth_client_id": "client-17",
        "oauth_client_secret_namespace": "oauth",
        "oauth_client_secret_key": "shared-client-secret",
    }.get(key, default))
    monkeypatch.setattr(
        plugin,
        "host_resolve_secret",
        lambda namespace, key: type("Secret", (), {"value": "client-secret"})(),
    )

    result = plugin._exchange_oauth_code({
        "grant_type": "authorization_code",
        "client_id": "client-17",
        "redirect_uri": "https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
        "code": "code-1",
        "code_verifier": "v" * 64,
    })

    assert result["refresh_token"] == "refresh-1"
    assert requests == [(('POST', 'http://gitea:3000/login/oauth/access_token'), {
        "egress": "gitea_oauth_token",
        "headers": {"Accept": "application/json"},
        "json": {
            "grant_type": "authorization_code",
            "client_id": "client-17",
            "client_secret": "client-secret",
            "redirect_uri": "https://panel.example.com/api/plugins/scm-gitea/oauth/callback",
            "code": "code-1",
            "code_verifier": "v" * 64,
        },
        "timeout": 15,
    })]
