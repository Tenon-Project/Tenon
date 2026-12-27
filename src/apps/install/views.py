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
    """安装前接口基类视图，提供 IP 级限流与安装状态/令牌守卫。"""

    authentication_classes = []
    permission_classes = []
    block_when_installed = True
    requires_install_token = False

    # IP 级速率限制：每 IP 每 60 秒最多 30 次请求
    _rate_limit_max = 30
    _rate_limit_window = 60

    def dispatch(self, request, *args, **kwargs):
        """执行速率限制、安装状态拦截与诊断令牌校验。

        Args:
            request: 传入的 HTTP 请求对象。
            *args: 位置 URL 参数。
            **kwargs: 关键字 URL 参数。

        Returns:
            守卫拦截响应或目标处理器的 DRF/HTTP 响应。
        """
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
    """返回系统当前安装状态与进度的 API 视图。"""

    block_when_installed = False
    response_serializer_class = InstallStatusResponseSerializer

    @extend_schema(responses=InstallStatusResponseSerializer)
    def get(self, request):
        """返回系统安装状态。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含安装状态与进度快照的 API 响应。
        """
        return install_api.status(request)


class InstallInitialDataAPIView(InstallBaseAPIView):
    """返回脱敏后的初始表单默认值及会话令牌的 API 视图。"""

    response_serializer_class = InstallInitialDataResponseSerializer

    @extend_schema(responses=InstallInitialDataResponseSerializer)
    def get(self, request):
        """返回安装向导初始表单数据。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含脱敏表单默认值和安装令牌的 API 响应。
        """
        return install_api.initial_data(request)


class InstallCheckEnvAPIView(InstallBaseAPIView):
    """对提交的依赖服务配置执行连通性检测的 API 视图。"""

    requires_install_token = True
    request_serializer_classes = {"post": InstallCheckEnvSerializer}
    response_serializer_classes = {"post": InstallEnvCheckResponseSerializer}

    @extend_schema(request=InstallCheckEnvSerializer, responses=InstallEnvCheckResponseSerializer)
    def post(self, request):
        """探测已配置的数据库、Redis、S3 与 TDengine 服务连通性。

        Args:
            request: 携带基础设施配置载荷的 DRF 请求对象。

        Returns:
            包含各项服务检测结果的 API 响应。
        """
        return install_api.check_env(request)


class InstallValidateAdminAPIView(InstallBaseAPIView):
    """校验初始管理员账户信息的 API 视图。"""

    request_serializer_classes = {"post": AdminConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=AdminConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """校验管理员账户字段。

        Args:
            request: 携带管理员配置载荷的 DRF 请求对象。

        Returns:
            指示校验结果的 API 响应。
        """
        return install_api.validate_admin(request)


class InstallValidateBasicConfigAPIView(InstallBaseAPIView):
    """校验基础站点配置字段的 API 视图。"""

    request_serializer_classes = {"post": BasicConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=BasicConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """校验基础站点配置字段。

        Args:
            request: 携带基础配置载荷的 DRF 请求对象。

        Returns:
            指示校验结果的 API 响应。
        """
        return install_api.validate_basic_config(request)


class InstallValidateDatabaseAPIView(InstallBaseAPIView):
    """校验数据库配置字段的 API 视图。"""

    request_serializer_classes = {"post": DatabaseConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=DatabaseConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """校验数据库配置字段。

        Args:
            request: 携带数据库配置载荷的 DRF 请求对象。

        Returns:
            指示校验结果的 API 响应。
        """
        return install_api.validate_database(request)


class InstallValidateRedisAPIView(InstallBaseAPIView):
    """校验 Redis 配置字段的 API 视图。"""

    request_serializer_classes = {"post": RedisConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=RedisConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """校验 Redis 配置字段。

        Args:
            request: 携带 Redis 配置载荷的 DRF 请求对象。

        Returns:
            指示校验结果的 API 响应。
        """
        return install_api.validate_redis(request)


class InstallValidateSecurityAPIView(InstallBaseAPIView):
    """校验初始安全策略设置的 API 视图。"""

    request_serializer_classes = {"post": SecurityConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=SecurityConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """校验安全策略字段。

        Args:
            request: 携带安全配置载荷的 DRF 请求对象。

        Returns:
            指示校验结果的 API 响应。
        """
        return install_api.validate_security(request)


class InstallTestEmailAPIView(InstallBaseAPIView):
    """发送测试邮件以校验 SMTP 配置的 API 视图。"""

    requires_install_token = True
    request_serializer_classes = {"post": EmailConfigSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=EmailConfigSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """使用提交的 SMTP 配置发送测试邮件。

        Args:
            request: 携带邮件配置载荷的 DRF 请求对象。

        Returns:
            指示测试邮件结果的 API 响应。
        """
        return install_api.test_email(request)


class InstallValidateExternalServicesAPIView(InstallBaseAPIView):
    """校验外部服务配置节的 API 视图。"""

    request_serializer_classes = {"post": ExternalServicesSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=ExternalServicesSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """校验外部服务配置。

        Args:
            request: 携带外部服务配置载荷的 DRF 请求对象。

        Returns:
            指示校验结果的 API 响应。
        """
        return install_api.validate_external_services(request)


class InstallCompleteAPIView(InstallBaseAPIView):
    """执行并完成系统首次安装的 API 视图。"""

    request_serializer_classes = {"post": InstallCompleteSerializer}
    response_serializer_classes = {"post": InstallMessageResponseSerializer}

    @extend_schema(request=InstallCompleteSerializer, responses=InstallMessageResponseSerializer)
    def post(self, request):
        """完成系统初始化安装流程。

        Args:
            request: 携带完整安装载荷的 DRF 请求对象。

        Returns:
            指示安装成功或失败的 API 响应。
        """
        return install_api.complete(request)
