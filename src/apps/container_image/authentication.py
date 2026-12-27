from __future__ import annotations

import secrets

from django.utils import timezone
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied

from src.apps.container_image.api import image_manager
from src.apps.container_image.models import ContainerImagePushSession
from src.util.service_principal import ServicePrincipal


class ContainerRegistryBasicAuthentication(BaseAuthentication):
    """使用 push/pull 临时会话的 Basic 认证校验 Docker Registry auth_request 请求。"""

    www_authenticate_realm = 'Basic realm="Tenon Container Registry"'

    def authenticate(self, request):
        """解析并校验请求头中的仓库临时会话凭证。

        Args:
            request: 当前 DRF/HTTP 请求对象。

        Returns:
            由 ``ServicePrincipal`` 和会话认证上下文字典组成的二元组。

        Raises:
            AuthenticationFailed: 缺少凭证或凭证已过期。
            PermissionDenied: 凭证密码校验不通过。
        """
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
        """返回认证质询使用的 WWW-Authenticate 响应头值。

        Args:
            request: 当前 DRF/HTTP 请求对象。

        Returns:
            Basic 认证 realm 字符串。
        """
        return self.www_authenticate_realm
