from drf_spectacular.utils import extend_schema
from django.core.cache import cache
from src.util.drf_views import SerializerAPIView
from src.util.Request import getClientIp
from src.util.logger import Log

from src.apps.install.api import install_api
from src.apps.install.serializers import (
    AdminConfigSerializer,
    BasicConfigSerializer,
    DatabaseConfigSerializer,
    EmailConfigSerializer,
    ExternalServicesSerializer,
    InstallEnvCheckResponseSerializer,
    InstallCheckEnvSerializer,
    InstallCompleteSerializer,
    InstallInitialDataResponseSerializer,
    InstallMessageResponseSerializer,
    InstallStatusResponseSerializer,
    RedisConfigSerializer,
    SecurityConfigSerializer,
)


class InstallBaseAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    block_when_installed = True
    requires_install_token = False

    # IP 级速率限制：每 IP 每 60 秒最多 30 次请求
    _rate_limit_max = 30
    _rate_limit_window = 60

    def dispatch(self, request, *args, **kwargs):
        client_ip = getClientIp(request) or "unknown"
        rate_key = f"install:rate:{client_ip}"
        current = cache.get(rate_key, 0)
        if isinstance(current, str):
            current = int(current)
        if current >= self._rate_limit_max:
            Log.warning(f"安装接口速率限制: IP={client_ip}, count={current}")
            from src.util.response_serializers import api_fail
            return api_fail(message="请求过于频繁，请稍后再试", http_status=429)
        try:
            cache.incr(rate_key)
        except ValueError:
            cache.set(rate_key, 1, timeout=self._rate_limit_window)

        if self.block_when_installed:
            blocked = install_api._check_not_installed()
            if blocked:
                return blocked
        if self.requires_install_token and request.method.upper() == 'POST':
            token_error = install_api.validate_install_token(request)
            if token_error:
                return token_error
        return super().dispatch(request, *args, **kwargs)


class InstallStatusAPIView(InstallBaseAPIView):
    block_when_installed = False
    response_serializer_class = InstallStatusResponseSerializer

    @extend_schema(responses=InstallStatusResponseSerializer)
    def get(self, request):
        return install_api.status(request)


class InstallInitialDataAPIView(InstallBaseAPIView):
    response_serializer_class = InstallInitialDataResponseSerializer

    @extend_schema(responses=InstallInitialDataResponseSerializer)
    def get(self, request):
        return install_api.initial_data(request)


class InstallCheckEnvAPIView(InstallBaseAPIView):
    requires_install_token = True
    request_serializer_classes = {"post": InstallCheckEnvSerializer}
    response_serializer_classes = {"post": InstallEnvCheckResponseSerializer}

    @extend_schema(request=InstallCheckEnvSerializer, responses=InstallEnvCheckResponseSerializer)
    def post(self, request):
        return install_api.check_env(request)


class InstallValidateAdminAPIView(InstallBaseAPIView):
    request_serializer_classes = {"post": AdminConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=AdminConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.validate_admin(request)


class InstallValidateBasicConfigAPIView(InstallBaseAPIView):
    request_serializer_classes = {"post": BasicConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=BasicConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.validate_basic_config(request)


class InstallValidateDatabaseAPIView(InstallBaseAPIView):
    request_serializer_classes = {"post": DatabaseConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=DatabaseConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.validate_database(request)


class InstallValidateRedisAPIView(InstallBaseAPIView):
    request_serializer_classes = {"post": RedisConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=RedisConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.validate_redis(request)


class InstallValidateSecurityAPIView(InstallBaseAPIView):
    request_serializer_classes = {"post": SecurityConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=SecurityConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.validate_security(request)


class InstallTestEmailAPIView(InstallBaseAPIView):
    requires_install_token = True
    request_serializer_classes = {"post": EmailConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=EmailConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.test_email(request)


class InstallValidateExternalServicesAPIView(InstallBaseAPIView):
    request_serializer_classes = {"post": ExternalServicesSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=ExternalServicesSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.validate_external_services(request)


class InstallCompleteAPIView(InstallBaseAPIView):
    request_serializer_classes = {"post": InstallCompleteSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=InstallCompleteSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        return install_api.complete(request)
