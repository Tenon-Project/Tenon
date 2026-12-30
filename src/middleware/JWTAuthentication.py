from rest_framework.authentication import BaseAuthentication
from rest_framework.request import Request
from src.middleware.AuthMiddleware import VerifiedBearer
from rest_framework.exceptions import APIException, AuthenticationFailed
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from src.util.jwtUtils import TokenBackendUnavailable, verify_token, SimpleUser, TokenExpired, TokenBlacklisted, TokenInvalid, TokenTypeMismatch


class AuthenticationBackendUnavailable(APIException):
    """令牌校验后端不可用时抛出的 HTTP 503 异常。"""

    status_code = 503
    default_detail = '认证状态服务暂不可用'
    default_code = 'authentication_backend_unavailable'


class JWTAuthentication(BaseAuthentication):
    """校验 Bearer JWT 访问令牌的 DRF 认证后端。"""

    def authenticate(self, request):
        """提取并校验 Bearer JWT 访问令牌，并填充请求身份属性。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            存在有效 Bearer JWT 时返回 ``(user, token)`` 元组；未提供 Bearer 令牌时返回 ``None``。

        Raises:
            AuthenticationFailed: 令牌过期、已撤销、无效或类型不匹配时抛出。
            AuthenticationBackendUnavailable: 认证状态后端不可用时抛出。
        """
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        if not auth_header.startswith('Bearer '):
            return None
        token = auth_header.split(' ', 1)[1].strip()
        if not token:
            return None

        raw_request = request._request if isinstance(request, Request) else request
        verified = vars(raw_request).get("_verified_bearer")
        if isinstance(verified, VerifiedBearer):
            if not verified.matches(raw_request, token):
                raise AuthenticationFailed('令牌无效')
            request.principal = verified.principal
            request.jwt_payload = verified.payload
            return SimpleUser.from_payload(verified.payload), token

        try:
            payload = verify_token(token, token_type='access')
        except TokenExpired:
            raise AuthenticationFailed('令牌已过期')
        except TokenBlacklisted:
            raise AuthenticationFailed('令牌已被撤销')
        except (TokenInvalid, TokenTypeMismatch):
            raise AuthenticationFailed('令牌无效')
        except TokenBackendUnavailable as error:
            raise AuthenticationBackendUnavailable() from error

        request.jwt_payload = payload
        request.user_id = payload.user_id
        request.username = payload.username
        request.is_node = payload.is_node
        request.node_uuid = payload.node_uuid
        user = SimpleUser.from_payload(payload)

        from src.apps.auth.service import build_principal_from_payload
        from src.apps.core.contracts.context import RequestContext
        request.principal = build_principal_from_payload(payload)
        request.context = RequestContext(
            request_id=request.request_id,
            principal=request.principal,
            ip=request.META.get("REMOTE_ADDR", ""),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            locale=request.META.get("HTTP_ACCEPT_LANGUAGE", "zh-hans").split(",", 1)[0] or "zh-hans",
            trace_id=request.request_id,
        )

        return (user, token)

    def authenticate_header(self, request):
        """返回 401 响应使用的 ``WWW-Authenticate`` 认证方案名称。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            认证方案字符串 ``"Bearer"``。
        """
        return 'Bearer'


class JWTAuthenticationScheme(OpenApiAuthenticationExtension):
    """在 OpenAPI 模式中描述 Bearer JWT 认证的扩展类。"""

    target_class = 'src.middleware.JWTAuthentication.JWTAuthentication'
    name = 'BearerAuth'

    def get_security_definition(self, auto_schema):
        """返回 OpenAPI HTTP Bearer JWT 安全方案定义。

        Args:
            auto_schema: ``drf-spectacular`` 自动模式生成器实例。

        Returns:
            描述 Bearer JWT 安全方案的字典。
        """
        return {
            'type': 'http',
            'scheme': 'bearer',
            'bearerFormat': 'JWT',
        }
