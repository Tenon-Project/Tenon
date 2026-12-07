from __future__ import annotations

import os
from unittest import TestCase
from unittest.mock import patch

from django.test import RequestFactory

from src.apps.auth.api.auth.node_pki import get_node_method_policies
from src.middleware.AuthMiddleware import AuthMiddleware


class GatewayMethodPolicyEndpointSecurityTest(TestCase):
    def test_gateway_method_policies_requires_shared_secret(self) -> None:
        request = RequestFactory().get("/api/auth/node/method-policies")
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-secret"}):
            response = get_node_method_policies(request)
        self.assertEqual(response.status_code, 403)

    def test_gateway_method_policies_returns_only_generated_node_policies(self) -> None:
        request = RequestFactory().get(
            "/api/auth/node/method-policies",
            HTTP_X_TENON_GATEWAY_SECRET="gateway-secret",
        )
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-secret"}):
            response = get_node_method_policies(request)

        self.assertEqual(response.status_code, 200)
        policies = response.data["data"]["policies"]
        self.assertTrue(policies)
        self.assertTrue(all(item["service"].startswith("tenon.node.v1.") for item in policies))
        self.assertTrue(all(item["full_method"].startswith("/tenon.node.v1.") for item in policies))
        self.assertIn("/api/auth/node/method-policies", AuthMiddleware.INTERNAL_HMAC_PATHS)
