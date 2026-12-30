from unittest.mock import patch

from django.test import RequestFactory
from rest_framework.exceptions import AuthenticationFailed
from rest_framework.request import Request

from src.apps.auth import service
from src.middleware.AuthMiddleware import AuthMiddleware
from src.middleware.JWTAuthentication import JWTAuthentication
from src.tests.base import BaseTestCase


class RequestIdentityTests(BaseTestCase):
    def test_download_ticket_keeps_context_restricted(self):
        raw = RequestFactory().get("/api/users/me/avatar", {"download_ticket": "one-use"})
        raw.request_id = "ticket"
        ticket = {"user_id": self.admin_user.id, "username": self.admin_user.userName, "path": raw.path_info}
        with patch("src.middleware.AuthMiddleware.consume_download_ticket", return_value=ticket), patch.object(
            service, "build_principal_from_payload", side_effect=AssertionError,
        ):
            self.assertIsNone(AuthMiddleware(lambda request: None).process_request(raw))
        self.assertIsNone(raw._verified_bearer)
        self.assertIs(raw.principal, raw.context.principal)
        self.assertEqual(raw.principal.principal_type, "download_ticket")
        self.assertFalse(raw.principal.is_superuser)
        self.assertEqual(raw.principal.permission_codes, ())

    def test_me_builds_one_principal_per_request(self):
        with patch.object(service, "build_principal_from_payload", wraps=service.build_principal_from_payload) as build:
            for token in (self.regular_token, self.admin_token):
                self.auth_client(token)
                self.assertEqual(self.client.get("/api/users/me").status_code, 200)
            self.assertEqual(build.call_count, 2)

    def test_verified_bearer_is_bound_to_request_and_token(self):
        def make_request():
            req = RequestFactory().get("/api/users/me", HTTP_AUTHORIZATION=f"Bearer {self.regular_token}")
            req.request_id = "test"
            req._log_context_tokens = []
            return req

        raw = make_request()
        self.assertIsNone(AuthMiddleware(lambda request: None).process_request(raw))
        backend = JWTAuthentication()
        with patch("src.middleware.JWTAuthentication.verify_token", side_effect=AssertionError):
            self.assertEqual(backend.authenticate(Request(raw))[1], self.regular_token)
            other = make_request()
            other._verified_bearer = raw._verified_bearer
            with self.assertRaises(AuthenticationFailed):
                backend.authenticate(Request(other))
            raw.META["HTTP_AUTHORIZATION"] = f"Bearer {self.admin_token}"
            with self.assertRaises(AuthenticationFailed):
                backend.authenticate(Request(raw))
