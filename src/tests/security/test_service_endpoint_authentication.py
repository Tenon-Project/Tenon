from __future__ import annotations

import base64
from datetime import timedelta
from unittest.mock import patch

from django.http import HttpResponse
from django.test import TestCase, override_settings
from django.utils import timezone
from rest_framework.permissions import AllowAny
from rest_framework.test import APIRequestFactory

from src.apps.container_image.api.image_manager import _hash_push_password
from src.apps.container_image.authentication import ContainerRegistryBasicAuthentication
from src.apps.container_image.models import ContainerImagePushSession
from src.apps.container_image.views import ContainerImageRegistryAuthAPIView
from src.apps.node_manager.authentication import RemoteDesktopGatewayAuthentication
from src.apps.node_manager.views import RemoteDesktopVerifyAPIView


def _basic(username: str, password: str) -> str:
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


class ServiceEndpointAuthenticationTests(TestCase):
    def setUp(self):
        self.factory = APIRequestFactory()

    def test_registry_auth_view_uses_custom_drf_authentication(self):
        assert ContainerImageRegistryAuthAPIView.authentication_classes == [ContainerRegistryBasicAuthentication]
        assert ContainerImageRegistryAuthAPIView.permission_classes == [AllowAny]

    def test_registry_auth_rejects_missing_basic_before_handler(self):
        request = self.factory.get("/api/container-images/registry-auth")
        with patch("src.apps.container_image.api.image_manager.registry_auth_request", return_value=HttpResponse(status=204)) as handler:
            response = ContainerImageRegistryAuthAPIView.as_view()(request)

        assert response.status_code == 401
        handler.assert_not_called()

    def test_registry_auth_accepts_active_push_session_basic_credentials(self):
        password = "push-secret"
        salt = "session-salt"
        session = ContainerImagePushSession.objects.create(
            repository="library/demo",
            tag="latest",
            architecture="x86_64",
            purpose="push",
            username="push_user",
            password_hash=_hash_push_password(password, salt),
            password_salt=salt,
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        request = self.factory.get(
            "/api/container-images/registry-auth",
            HTTP_AUTHORIZATION=_basic(session.username, password),
        )

        with patch("src.apps.container_image.api.image_manager.registry_auth_request", return_value=HttpResponse(status=204)) as handler:
            response = ContainerImageRegistryAuthAPIView.as_view()(request)

        assert response.status_code == 204
        handler.assert_called_once()

    def test_registry_auth_rejects_wrong_password_before_handler(self):
        salt = "session-salt"
        session = ContainerImagePushSession.objects.create(
            repository="library/demo",
            tag="latest",
            architecture="x86_64",
            purpose="push",
            username="push_user",
            password_hash=_hash_push_password("right-password", salt),
            password_salt=salt,
            expires_at=timezone.now() + timedelta(minutes=10),
        )
        request = self.factory.get(
            "/api/container-images/registry-auth",
            HTTP_AUTHORIZATION=_basic(session.username, "wrong-password"),
        )

        with patch("src.apps.container_image.api.image_manager.registry_auth_request", return_value=HttpResponse(status=204)) as handler:
            response = ContainerImageRegistryAuthAPIView.as_view()(request)

        assert response.status_code == 403
        handler.assert_not_called()

    def test_remote_desktop_verify_view_uses_custom_gateway_authentication(self):
        assert RemoteDesktopVerifyAPIView.authentication_classes == [RemoteDesktopGatewayAuthentication]
        assert RemoteDesktopVerifyAPIView.permission_classes == [AllowAny]

    @override_settings(REMOTE_DESKTOP={"GATEWAY_VERIFY_SECRET": "gateway-secret"})
    def test_remote_desktop_verify_rejects_missing_gateway_secret_before_handler(self):
        request = self.factory.post(
            "/api/nodes/remote-desktop/sessions/verify",
            {"token": "session-token", "role": "client"},
            format="json",
        )
        with patch("src.apps.node_manager.api.remote_desktop.verify_session", return_value=HttpResponse(status=204)) as handler:
            response = RemoteDesktopVerifyAPIView.as_view()(request)

        assert response.status_code == 403
        handler.assert_not_called()

    @override_settings(REMOTE_DESKTOP={"GATEWAY_VERIFY_SECRET": "gateway-secret"})
    def test_remote_desktop_verify_accepts_gateway_secret_header(self):
        request = self.factory.post(
            "/api/nodes/remote-desktop/sessions/verify",
            {"token": "session-token", "role": "client"},
            format="json",
            HTTP_X_REMOTE_DESKTOP_SECRET="gateway-secret",
        )
        with patch("src.apps.node_manager.api.remote_desktop.verify_session", return_value=HttpResponse(status=204)) as handler:
            response = RemoteDesktopVerifyAPIView.as_view()(request)

        assert response.status_code == 204
        handler.assert_called_once()
