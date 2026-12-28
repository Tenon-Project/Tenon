"""网关方法策略端点的共享密钥鉴权与条件 GET 缓存测试。"""

from __future__ import annotations

import hashlib
import json
import os
from unittest import TestCase
from unittest.mock import patch

from django.test import Client, RequestFactory, override_settings

from src.apps.auth.api.auth.node_pki import _node_method_policy_snapshot, get_node_method_policies
from src.middleware.AuthMiddleware import AuthMiddleware


class GatewayMethodPolicyEndpointSecurityTest(TestCase):
    """网关方法策略端点的鉴权、ETag 与密钥轮换行为。"""

    def test_gateway_method_policies_requires_shared_secret(self) -> None:
        """缺少网关共享密钥的请求被拒绝（403）。"""
        request = RequestFactory().get("/api/auth/node/method-policies")
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-secret"}):
            response = get_node_method_policies(request)
        self.assertEqual(response.status_code, 403)

    def test_gateway_method_policies_returns_only_generated_node_policies(self) -> None:
        """带共享密钥时只返回生成的节点方法策略。"""
        request = RequestFactory().get(
            "/api/auth/node/method-policies",
            HTTP_X_TENON_GATEWAY_SECRET="gateway-secret",
        )
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-secret"}):
            response = get_node_method_policies(request)

        self.assertEqual(response.status_code, 200)
        policies = json.loads(response.content)["data"]["policies"]
        self.assertTrue(policies)
        self.assertTrue(all(item["service"].startswith("tenon.node.v1.") for item in policies))
        self.assertTrue(all(item["full_method"].startswith("/tenon.node.v1.") for item in policies))
        self.assertIn("/api/auth/node/method-policies", AuthMiddleware.INTERNAL_HMAC_PATHS)

    @override_settings(ALLOWED_HOSTS=["testserver"])
    def test_http_conditional_get_requires_authentication_and_reuses_snapshot(self) -> None:
        """条件 GET 需鉴权并复用快照；契约变更与密钥轮换均反映到 ETag。"""
        client = Client()
        path = "/api/auth/node/method-policies"
        _node_method_policy_snapshot.cache_clear()
        self.addCleanup(_node_method_policy_snapshot.cache_clear)
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "gateway-secret"}):
            first = client.get(path, HTTP_X_TENON_GATEWAY_SECRET="gateway-secret")
            self.assertEqual(first.status_code, 200)
            etag = first["ETag"]
            self.assertEqual(etag, f'"sha256-{hashlib.sha256(first.content).hexdigest()}"')
            self.assertIn("private", first["Cache-Control"])
            self.assertIn("no-cache", first["Cache-Control"])
            self.assertIn("X-Tenon-Gateway-Secret", first["Vary"])
            self.assertEqual(_node_method_policy_snapshot.cache_info().misses, 1)
            for secret in ("wrong-secret", ""):
                rejected = client.get(path, HTTP_X_TENON_GATEWAY_SECRET=secret, HTTP_IF_NONE_MATCH=etag)
                self.assertEqual(rejected.status_code, 403)
            unchanged = client.get(path, HTTP_X_TENON_GATEWAY_SECRET="gateway-secret", HTTP_IF_NONE_MATCH=etag)
            self.assertEqual(unchanged.status_code, 304)
            self.assertEqual(unchanged.content, b"")
            self.assertEqual(unchanged["ETag"], etag)
            self.assertEqual(_node_method_policy_snapshot.cache_info().misses, 1)

            # 新的面板 worker 上安装了另一份生成的契约快照。
            from src.gen.tenon_proto import method_policy
            changed = dict(method_policy.METHOD_POLICIES)
            removed = next(key for key, policy in changed.items() if policy.service.startswith("tenon.node.v1."))
            del changed[removed]
            _node_method_policy_snapshot.cache_clear()
            with patch.object(method_policy, "METHOD_POLICIES", changed):
                updated = client.get(path, HTTP_X_TENON_GATEWAY_SECRET="gateway-secret", HTTP_IF_NONE_MATCH=etag)
                self.assertEqual(updated.status_code, 200)
                self.assertNotEqual(updated["ETag"], etag)
                self.assertNotIn(removed, [policy["full_method"] for policy in updated.json()["data"]["policies"]])
                self.assertEqual(updated["ETag"], f'"sha256-{hashlib.sha256(updated.content).hexdigest()}"')

        # 凭据轮换后，每个条件 GET 仍必须重新鉴权。
        with patch.dict(os.environ, {"TENON_GATEWAY_INTERNAL_SECRET": "rotated-secret"}):
            denied = client.get(path, HTTP_X_TENON_GATEWAY_SECRET="gateway-secret", HTTP_IF_NONE_MATCH=etag)
            self.assertEqual(denied.status_code, 403)
