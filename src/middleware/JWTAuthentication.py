from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import APIException, AuthenticationFailed
from drf_spectacular.extensions import OpenApiAuthenticationExtension
from src.util.jwtUtils import TokenBackendUnavailable, verify_token, SimpleUser, TokenExpired, TokenBlacklisted, TokenInvalid, TokenTypeMismatch


class AuthenticationBackendUnavailable(APIException):
    status_code = 503
    default_detail = '认证状态服务暂不可用'
    default_code = 'authentication_backend_unavailable'


class JWTAuthentication(BaseAuthentication):

    def authenticate(self, request):
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        if not auth_header.startswith('Bearer '):
            return None
        token = auth_header.split(' ', 1)[1].strip()
        if not token:
            return None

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
        return 'Bearer'


class JWTAuthenticationScheme(OpenApiAuthenticationExtension):
    target_class = 'src.middleware.JWTAuthentication.JWTAuthentication'
    name = 'BearerAuth'

    def get_security_definition(self, auto_schema):
        return {
            'type': 'http',
            'scheme': 'bearer',
            'bearerFormat': 'JWT',
        }
