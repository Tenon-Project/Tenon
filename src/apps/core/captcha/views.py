"""验证码 API 视图：状态、挑战、提供方列表与校验（匿名可访问）。"""

from drf_spectacular.utils import extend_schema

from src.apps.core.captcha.registry import captcha_registry
from src.util.drf_views import SerializerAPIView
from src.util.response_serializers import response_serializer


CaptchaResponseSerializer = response_serializer("CaptchaResponseSerializer")


class CaptchaStateAPIView(SerializerAPIView):
    """验证码系统状态视图（匿名）。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(responses=CaptchaResponseSerializer)
    def get(self, request):
        """返回验证码系统的当前状态。"""
        return captcha_registry.api_state(request)


class CaptchaChallengeAPIView(SerializerAPIView):
    """验证码挑战视图：GET 获取挑战，POST 提交挑战交互（匿名）。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(responses=CaptchaResponseSerializer)
    def get(self, request):
        """获取一个新的验证码挑战。"""
        return captcha_registry.api_challenge(request)

    @extend_schema(request=None, responses=CaptchaResponseSerializer)
    def post(self, request):
        """提交验证码挑战交互结果。"""
        return captcha_registry.api_challenge(request)


class CaptchaProvidersAPIView(SerializerAPIView):
    """验证码提供方列表视图（匿名）。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(responses=CaptchaResponseSerializer)
    def get(self, request):
        """返回可用的验证码提供方列表。"""
        return captcha_registry.api_providers(request)


class CaptchaVerifyAPIView(SerializerAPIView):
    """验证码校验视图（匿名）。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(request=None, responses=CaptchaResponseSerializer)
    def post(self, request):
        """校验验证码并返回结果。"""
        return captcha_registry.api_verify(request)
