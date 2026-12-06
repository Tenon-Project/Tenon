from src.tests.base import BaseTestCase


class OAuth2PublicPathTests(BaseTestCase):
    def setUp(self):
        super().setUp()
        self.client.credentials()

    def assertNotTokenMissing(self, response):
        try:
            data = response.json()
        except ValueError:
            data = {}
        self.assertNotEqual(data.get("code"), "TOKEN_MISSING")

    def test_login_methods_is_public_before_local_login(self):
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
