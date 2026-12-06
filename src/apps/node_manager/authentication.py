from __future__ import annotations

import hmac

from django.conf import settings
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import PermissionDenied

from src.util.service_principal import ServicePrincipal


class RemoteDesktopGatewayAuthentication(BaseAuthentication):
    """Authenticate remote desktop gateway verification callbacks."""

    def authenticate(self, request):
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
        try:
            data = request.data
        except Exception:
            return ""
        if isinstance(data, dict):
            return str(data.get("gateway_secret") or "")
        return ""
