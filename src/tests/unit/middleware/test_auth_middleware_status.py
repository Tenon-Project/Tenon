"""P1-15 认证中间件状态码契约测试。

token 失效类（缺失/过期/撤销/非法/登录态丢失）统一 401——前端据此弹出
重新登录；权限与账户状态类（节点路径越界、账户禁用）保持 403——已认证
但被拒绝。认证后端不可用保持 503。
"""
from __future__ import annotations

from unittest.mock import patch

from django.test import RequestFactory, SimpleTestCase

from src.middleware.AuthMiddleware import AuthMiddleware
from src.util.jwtUtils import (
    TokenBackendUnavailable,
    TokenBlacklisted,
    TokenExpired,
    TokenInvalid,
    TokenTypeMismatch,
)


class TokenStatusContractTests(SimpleTestCase):
    """token 失效面统一 401。"""

    def _run(self, exc: Exception) -> object:
        """让 verify_token 抛出指定异常，返回中间件的处理响应。"""
        request = RequestFactory().get("/api/dashboard/statistics")
        request.META["HTTP_AUTHORIZATION"] = "Bearer some-token"
        with (
            patch.object(AuthMiddleware, "_is_public_plugin_route", return_value=False),
            patch("src.middleware.AuthMiddleware.verify_token", side_effect=exc),
        ):
            return AuthMiddleware(lambda req: None).process_request(request)

    def test_session_database_outage_returns_503(self):
        from django.db import OperationalError
        from src.util.jwtUtils import generate_access_token

        request = RequestFactory().get("/api/dashboard/statistics")
        token = generate_access_token(7, "member", session_id="55a285ac-1432-4935-9480-e0fa9fb2998a")
        request.META["HTTP_AUTHORIZATION"] = f"Bearer {token}"
        with (
            patch.object(AuthMiddleware, "_is_public_plugin_route", return_value=False),
            patch("src.util.jwtUtils.cache.get", return_value=None),
            patch("src.apps.auth.services.login_devices.validate_token_session",
                  side_effect=OperationalError("private connection details")),
        ):
            response = AuthMiddleware(lambda req: None).process_request(request)
        self.assertEqual(response.status_code, 503)
        self.assertIn(b"AUTH_BACKEND_UNAVAILABLE", response.content)
        self.assertNotIn(b"private connection details", response.content)

    def test_missing_token_is_401(self):
        """完全不带 Authorization 头时返回 401。"""
        request = RequestFactory().get("/api/dashboard/statistics")
        response = AuthMiddleware(lambda req: None).process_request(request)
        self.assertEqual(response.status_code, 401)

    def test_expired_token_is_401(self):
        """令牌过期返回 401。"""
        self.assertEqual(self._run(TokenExpired()).status_code, 401)

    def test_blacklisted_token_is_401(self):
        """令牌已登出进入黑名单时返回 401。"""
        self.assertEqual(self._run(TokenBlacklisted()).status_code, 401)

    def test_invalid_token_is_401(self):
        """令牌非法（签名或结构错误）返回 401。"""
        self.assertEqual(self._run(TokenInvalid()).status_code, 401)

    def test_type_mismatch_token_is_401(self):
        """令牌类型与请求场景不匹配时返回 401。"""
        self.assertEqual(self._run(TokenTypeMismatch()).status_code, 401)

    def test_missing_user_row_is_401(self):
        """登录态失效（用户行不存在）→ NOT_AUTHENTICATED 401。"""
        request = RequestFactory().get("/api/dashboard/statistics")
        request.META["HTTP_AUTHORIZATION"] = "Bearer user-token"
        request.request_id = "trace-test"
        request._log_context_tokens = []
        payload = type(
            "P", (), {"is_node": False, "user_id": 7, "node_uuid": None, "username": "u"},
        )()
        with (
            patch.object(AuthMiddleware, "_is_public_plugin_route", return_value=False),
            patch("src.middleware.AuthMiddleware.verify_token", return_value=payload),
            patch.object(AuthMiddleware, "_resolve_user_state", return_value=None),
        ):
            response = AuthMiddleware(lambda req: None).process_request(request)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(getattr(response, "status_code", None), 401)
        self.assertIn("NOT_AUTHENTICATED", response.content.decode())

    def test_auth_backend_unavailable_is_503(self):
        """认证后端自身不可用属服务端故障，返回 503 而非 401。"""
        self.assertEqual(self._run(TokenBackendUnavailable()).status_code, 503)


class RejectionStatusContractTests(SimpleTestCase):
    """已认证后的拒绝面保持 403。"""

    def test_node_path_outside_allowlist_is_403(self):
        """节点令牌访问允许清单外的用户接口返回 403。"""
        request = RequestFactory().get("/api/user_manager/users")
        request.META["HTTP_AUTHORIZATION"] = "Bearer node-token"
        request.request_id = "trace-test"
        request._log_context_tokens = []
        payload = type(
            "P", (), {"is_node": True, "user_id": 0, "node_uuid": "n-1", "username": "node"},
        )()
        with (
            patch.object(AuthMiddleware, "_is_public_plugin_route", return_value=False),
            patch("src.middleware.AuthMiddleware.verify_token", return_value=payload),
        ):
            response = AuthMiddleware(lambda req: None).process_request(request)
        self.assertEqual(response.status_code, 403)

    def test_account_disabled_is_403(self):
        """账户被禁用时已认证请求返回 403。"""
        request = RequestFactory().get("/api/dashboard/statistics")
        request.META["HTTP_AUTHORIZATION"] = "Bearer user-token"
        request.request_id = "trace-test"
        request._log_context_tokens = []
        payload = type(
            "P", (), {"is_node": False, "user_id": 7, "node_uuid": None, "username": "u"},
        )()
        with (
            patch.object(AuthMiddleware, "_is_public_plugin_route", return_value=False),
            patch("src.middleware.AuthMiddleware.verify_token", return_value=payload),
            patch.object(AuthMiddleware, "_resolve_user_state", return_value=True),
        ):
            response = AuthMiddleware(lambda req: None).process_request(request)
        self.assertEqual(response.status_code, 403)
