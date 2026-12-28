"""OAuth2 注册表对外部 HTTP 边界的单元测试。"""

from django.test import SimpleTestCase
from unittest.mock import patch


class _OAuth2Response:
    """模拟第三方 OAuth2 服务端的 HTTP 响应对象。"""

    def __init__(self, payload=None, *, status_code=200, text=""):
        """记录响应体、状态码与原始文本。"""
        self._payload = payload or {}
        self.status_code = status_code
        self.text = text

    def json(self):
        """返回预置的 JSON 响应体。"""
        return self._payload


class OAuth2RegistryHttpBoundaryTests(SimpleTestCase):
    """校验 OAuth2 注册表只经由受限 HTTP 助手访问外部服务。"""

    def _provider(self):
        """构造一个演示用的 OAuth2 提供方配置。"""
        return {
            "id": "demo",
            "client_id": "client-id",
            "client_secret": "client-secret",
            "redirect_uri": "https://panel.example/api/oauth2/callback",
            "token_url": "https://provider.example/token",
            "userinfo_url": "https://provider.example/userinfo",
            "email_url": "https://provider.example/emails",
            "token_headers": {},
            "userinfo_headers": {},
            "email_headers": {},
            "profile_map": {"email": "_oauth2_primary_email"},
        }

    def test_oauth2_external_requests_use_bounded_http_helper(self):
        """验证换取令牌与拉取用户信息都走带超时的 HTTP 助手。"""
        from src.apps.core.oauth2 import registry

        provider = self._provider()
        calls = []

        def fake_request(method, url, **kwargs):
            """桩函数：按 URL 后缀返回预置的令牌/用户信息/邮箱响应。"""
            calls.append((method, url, kwargs))
            if url.endswith("/token"):
                return _OAuth2Response({"access_token": "access-token"})
            if url.endswith("/userinfo"):
                return _OAuth2Response({"id": "external-id"})
            return _OAuth2Response([{"email": "user@example.com", "primary": True, "verified": True}])

        with patch("src.apps.core.oauth2.registry.requests.request", side_effect=fake_request):
            token_data = registry.oauth2_registry._exchange_code(provider, "auth-code")
            profile = registry.oauth2_registry._fetch_profile(provider, token_data)

        self.assertEqual(token_data["access_token"], "access-token")
        self.assertEqual(profile["email"], "user@example.com")
        self.assertEqual([call[0] for call in calls], ["POST", "GET", "GET"])
        self.assertTrue(all("timeout" in call[2] for call in calls))

    def test_oauth2_http_error_is_sanitized(self):
        """验证 HTTP 错误信息经脱敏后才抛给调用方。"""
        from src.apps.core.oauth2.registry import oauth2_registry

        with patch(
            "src.apps.core.oauth2.registry.requests.request",
            return_value=_OAuth2Response(status_code=400, text="token=secret-value"),
        ):
            with self.assertRaises(RuntimeError) as ctx:
                oauth2_registry._exchange_code(self._provider(), "auth-code")

        self.assertNotIn("secret-value", str(ctx.exception))
