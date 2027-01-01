"""服务侧端点认证边界测试。

覆盖镜像仓库 Basic 认证与远程桌面网关密钥认证在进入业务处理器前的
放行与拒绝行为，确保凭证校验失败时不会触达下游处理逻辑。
"""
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
    """构造 HTTP Basic 认证头的值。"""
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


class ServiceEndpointAuthenticationTests(TestCase):
    """服务侧端点的认证类与凭证校验测试。"""

    def setUp(self):
        """初始化 DRF 请求工厂。"""
        self.factory = APIRequestFactory()

    def test_registry_auth_view_uses_custom_drf_authentication(self):
        """镜像仓库认证视图必须挂载自定义 DRF 认证类。"""
        assert ContainerImageRegistryAuthAPIView.authentication_classes == [ContainerRegistryBasicAuthentication]
        assert ContainerImageRegistryAuthAPIView.permission_classes == [AllowAny]

    def test_registry_auth_rejects_missing_basic_before_handler(self):
        """缺少 Basic 凭证时必须在进入处理器前返回 401。"""
        request = self.factory.get("/api/container-images/registry-auth")
        with patch("src.apps.container_image.api.image_manager.registry_auth_request", return_value=HttpResponse(status=204)) as handler:
            response = ContainerImageRegistryAuthAPIView.as_view()(request)

        assert response.status_code == 401
        assert response["WWW-Authenticate"] == 'Basic realm="Tenon Container Registry"'
        handler.assert_not_called()

    def test_registry_auth_accepts_active_push_session_basic_credentials(self):
        """有效推送会话的 Basic 凭证应通过认证并进入处理器。"""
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
        """密码错误时必须在进入处理器前返回 403。"""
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
        """远程桌面验证视图必须挂载网关认证类。"""
        assert RemoteDesktopVerifyAPIView.authentication_classes == [RemoteDesktopGatewayAuthentication]
        assert RemoteDesktopVerifyAPIView.permission_classes == [AllowAny]

    @override_settings(REMOTE_DESKTOP={"GATEWAY_VERIFY_SECRET": "gateway-secret"})
    def test_remote_desktop_verify_rejects_missing_gateway_secret_before_handler(self):
        """缺少网关密钥头时必须在进入处理器前返回 403。"""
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
        """携带正确网关密钥头的请求应通过认证并进入处理器。"""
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
