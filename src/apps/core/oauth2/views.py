"""OAuth2 登录流程 API 视图：统一委托 oauth2_registry 处理。"""

from drf_spectacular.utils import extend_schema

from src.apps.core.oauth2.registry import oauth2_registry
from src.util.drf_views import SerializerAPIView
from src.util.response_serializers import response_serializer


OAuth2ResponseSerializer = response_serializer("OAuth2ResponseSerializer")


class OAuth2LoginMethodsAPIView(SerializerAPIView):
    """公开接口：返回可用的 OAuth2 登录方式列表。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        """返回登录方式清单。"""
        return oauth2_registry.api_login_methods(request)


class OAuth2ProvidersAPIView(SerializerAPIView):
    """公开接口：返回 OAuth2 服务商列表（OAuth2 未启用时返回 403）。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        """返回提供者列表。"""
        return oauth2_registry.api_list_providers(request)


class OAuth2AuthorizeAPIView(SerializerAPIView):
    """公开接口：OAuth2 授权入口，重定向到提供者授权页。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        """发起授权流程。"""
        return oauth2_registry.api_authorize(request)


class OAuth2CallbackAPIView(SerializerAPIView):
    """公开接口：服务商授权回调，校验 state、换取令牌并完成登录或进入二次验证。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        """处理 GET 回调。"""
        return oauth2_registry.api_callback(request)

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        """处理 POST 回调。"""
        return oauth2_registry.api_callback(request)


class OAuth2LoginTicketExchangeAPIView(SerializerAPIView):
    """公开接口：用一次性登录票据兑换会话凭据。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        """兑换登录票据。"""
        return oauth2_registry.api_exchange_login_ticket(request)


class OAuth2TwoFactorStateAPIView(SerializerAPIView):
    """公开接口：查询 OAuth2 登录流程的二次验证状态。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        """返回二次验证状态。"""
        return oauth2_registry.api_two_factor_state(request)


class OAuth2TwoFactorVerifyAPIView(SerializerAPIView):
    """公开接口：校验 OAuth2 登录流程中的二次验证码。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        """校验二次验证码并推进登录流程。"""
        return oauth2_registry.api_two_factor_verify(request)
