from __future__ import annotations

import secrets

from django.utils import timezone
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied

from src.apps.container_image.api import image_manager
from src.apps.container_image.models import ContainerImagePushSession
from src.util.service_principal import ServicePrincipal


class ContainerRegistryBasicAuthentication(BaseAuthentication):
    """Authenticate Docker Registry auth_request calls with push/pull session Basic auth."""

    www_authenticate_realm = 'Basic realm="Tenon Container Registry"'

    def authenticate(self, request):
        username, password = image_manager._decode_basic_auth(request.META.get("HTTP_AUTHORIZATION", ""))
        if not username or not password:
            raise AuthenticationFailed("registry credentials required")

        session = ContainerImagePushSession.objects.filter(username=username, status="active").first()
        now = timezone.now()
        if not session or session.expires_at < now:
            if session and session.status == "active":
                session.status = "expired"
                session.save(update_fields=["status"])
            raise AuthenticationFailed("registry credentials expired")

        hashed = image_manager._hash_push_password(password, session.password_salt)
        if not secrets.compare_digest(session.password_hash, hashed):
            raise PermissionDenied("registry credentials invalid")

        request.container_registry_auth = {
            "session_id": str(session.id),
            "repository": session.repository,
            "purpose": session.purpose,
            "username": session.username,
        }
        return ServicePrincipal("container-registry", username=session.username), request.container_registry_auth

    def authenticate_header(self, request):
        return self.www_authenticate_realm
