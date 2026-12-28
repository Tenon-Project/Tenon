"""OAuth2 公开路径测试：登录前置端点必须绕过 JWT 中间件。"""

from src.tests.base import BaseTestCase


class OAuth2PublicPathTests(BaseTestCase):
    """验证 OAuth2 登录链路端点在未携带凭据时不被拦截为 TOKEN_MISSING。"""

    def setUp(self):
        """清空认证凭据，确保请求处于未登录状态。"""
        super().setUp()
        self.client.credentials()

    def assertNotTokenMissing(self, response):
        """断言响应不是 TOKEN_MISSING 错误。"""
        try:
            data = response.json()
        except ValueError:
            data = {}
        self.assertNotEqual(data.get("code"), "TOKEN_MISSING")

    def test_login_methods_is_public_before_local_login(self):
        """本地登录前可匿名获取可用的登录方式列表。"""
        response = self.client.get(
            "/api/oauth2/login-methods",
            {
                "next": "/login?redirect=%2Fadmin%2Fworkers%2Fdlq",
                "lang": "zh-CN",
            },
        )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data["status"], 1)
        self.assertIsInstance(data["data"], list)

    def test_oauth2_login_flow_endpoints_bypass_jwt_middleware(self):
        """OAuth2 登录流程各端点均不受 JWT 中间件阻断。"""
        cases = [
            ("get", "/api/oauth2/providers", {"lang": "zh-CN"}),
            ("get", "/api/oauth2/authorize", {"lang": "zh-CN"}),
            ("get", "/api/oauth2/callback", {"lang": "zh-CN"}),
            ("post", "/api/oauth2/login-ticket/exchange", {"ticket": "missing"}),
            ("post", "/api/oauth2/two-factor/state", {"ticket": "missing"}),
            ("post", "/api/oauth2/two-factor/verify", {"ticket": "missing", "code": "000000"}),
        ]

        for method, path, payload in cases:
            with self.subTest(path=path):
                if method == "get":
                    response = self.client.get(path, payload)
                else:
                    response = self.client.post(path, payload, format="json")
                self.assertNotTokenMissing(response)
