from drf_spectacular.utils import extend_schema

from src.apps.core.oauth2.registry import oauth2_registry
from src.util.drf_views import SerializerAPIView
from src.util.response_serializers import response_serializer


OAuth2ResponseSerializer = response_serializer("OAuth2ResponseSerializer")


class OAuth2LoginMethodsAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        return oauth2_registry.api_login_methods(request)


class OAuth2ProvidersAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        return oauth2_registry.api_list_providers(request)


class OAuth2AuthorizeAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        return oauth2_registry.api_authorize(request)


class OAuth2CallbackAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(responses=OAuth2ResponseSerializer)
    def get(self, request):
        return oauth2_registry.api_callback(request)

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        return oauth2_registry.api_callback(request)


class OAuth2LoginTicketExchangeAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        return oauth2_registry.api_exchange_login_ticket(request)


class OAuth2TwoFactorStateAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        return oauth2_registry.api_two_factor_state(request)


class OAuth2TwoFactorVerifyAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = OAuth2ResponseSerializer

    @extend_schema(request=None, responses=OAuth2ResponseSerializer)
    def post(self, request):
        return oauth2_registry.api_two_factor_verify(request)
