from drf_spectacular.utils import extend_schema

from src.apps.core.captcha.registry import captcha_registry
from src.util.drf_views import SerializerAPIView
from src.util.response_serializers import response_serializer


CaptchaResponseSerializer = response_serializer("CaptchaResponseSerializer")


class CaptchaStateAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(responses=CaptchaResponseSerializer)
    def get(self, request):
        return captcha_registry.api_state(request)


class CaptchaChallengeAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(responses=CaptchaResponseSerializer)
    def get(self, request):
        return captcha_registry.api_challenge(request)

    @extend_schema(request=None, responses=CaptchaResponseSerializer)
    def post(self, request):
        return captcha_registry.api_challenge(request)


class CaptchaProvidersAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(responses=CaptchaResponseSerializer)
    def get(self, request):
        return captcha_registry.api_providers(request)


class CaptchaVerifyAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = CaptchaResponseSerializer

    @extend_schema(request=None, responses=CaptchaResponseSerializer)
    def post(self, request):
        return captcha_registry.api_verify(request)
