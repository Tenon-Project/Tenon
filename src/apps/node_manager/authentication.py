"""远程桌面网关校验回调的 DRF 认证：以共享密钥验证回调来源。"""
from __future__ import annotations

import hmac

from django.conf import settings
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import PermissionDenied

from src.util.service_principal import ServicePrincipal


class RemoteDesktopGatewayAuthentication(BaseAuthentication):
    """认证远程桌面网关的校验回调。"""

    def authenticate(self, request):
        """校验回调携带的网关共享密钥，通过则返回服务主体。

        Args:
            request: 当前 HTTP 请求。

        Returns:
            ``(ServicePrincipal, 认证信息字典)`` 二元组。

        Raises:
            PermissionDenied: 未配置校验密钥或凭据不匹配时抛出。
        """
        expected = (settings.REMOTE_DESKTOP or {}).get("GATEWAY_VERIFY_SECRET") or ""
        if not expected:
            raise PermissionDenied("remote desktop gateway verify secret is not configured")

        actual = request.META.get("HTTP_X_REMOTE_DESKTOP_SECRET") or self._body_gateway_secret(request)
        if not hmac.compare_digest(str(expected), str(actual or "")):
            raise PermissionDenied("remote desktop gateway credentials invalid")

        request.remote_desktop_gateway_auth = {"service": "remote-desktop-gateway"}
        return ServicePrincipal("remote-desktop-gateway"), request.remote_desktop_gateway_auth

    @staticmethod
    def _body_gateway_secret(request) -> str:
        """从请求体中提取 gateway_secret 字段，请求体不可读时返回空串。"""
        try:
            data = request.data
        except Exception:
            return ""
        if isinstance(data, dict):
            return str(data.get("gateway_secret") or "")
        return ""
