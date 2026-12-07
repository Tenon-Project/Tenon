from drf_spectacular.utils import OpenApiTypes, extend_schema
from rest_framework.permissions import AllowAny
from src.util.drf_views import SerializerAPIView

from src.apps.auth.serializers import (
    AuthMessageResponseSerializer,
    AuthLoginResponseSerializer,
    LoginSerializer,
    AuthNodeLoginResponseSerializer,
    AuthCaptchaChallengeResponseSerializer,
    AuthPublicKeyResponseSerializer,
    AuthStatusResponseSerializer,
    AuthTicketResponseSerializer,
    AuthTokenPairResponseSerializer,
    ForgotPasswordResetSerializer,
    NodeAuthRequestSerializer,
    NodeEnrollSerializer,
    NodeRenewCertSerializer,
    OtpEmailCodeResponseSerializer,
    OtpQrcodeResponseSerializer,
    OtpCodeSerializer,
    OtpVerifyQuerySerializer,
    OtpUnbindResponseSerializer,
    PasswordResetRequestSerializer,
    RefreshTokenSerializer,
    TwoFactorBindStartSerializer,
    TwoFactorCodeSerializer,
    TwoFactorChallengeSerializer,
    TwoFactorProvidersResponseSerializer,
    TwoFactorRecoveryGenerateSerializer,
    TwoFactorStateResponseSerializer,
    TwoFactorChallengeResponseSerializer,
)
from src.apps.auth.api.auth.node_auth_drf import NodeAuthViewSet
from src.apps.auth.api.auth import node_pki
from src.apps.auth.api.auth.user_auth_drf import AuthViewSet
from src.apps.auth.api import two_factor
from src.apps.auth.api import password_reset
from src.apps.auth.api.otp import otp, otp_bind, otp_unbind


class AuthPublicKeyAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthPublicKeyResponseSerializer

    @extend_schema(responses=AuthPublicKeyResponseSerializer)
    def get(self, request):
        return AuthViewSet().public_key(request)


class AuthLoginAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": LoginSerializer}
    response_serializer_classes = {"post": AuthLoginResponseSerializer}

    @extend_schema(request=LoginSerializer, responses=AuthLoginResponseSerializer)
    def post(self, request):
        return AuthViewSet().login(request)


class AuthLogoutAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(request=None, responses=AuthMessageResponseSerializer)
    def post(self, request):
        return AuthViewSet().logout(request)


class AuthStatusAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthStatusResponseSerializer

    @extend_schema(responses=AuthStatusResponseSerializer)
    def get(self, request):
        return AuthViewSet().status(request)


class AuthRefreshAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": RefreshTokenSerializer}
    response_serializer_classes = {"post": AuthTokenPairResponseSerializer}

    @extend_schema(request=RefreshTokenSerializer, responses=AuthTokenPairResponseSerializer)
    def post(self, request):
        return AuthViewSet().refresh(request)


class PasswordResetRequestAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": PasswordResetRequestSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=PasswordResetRequestSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        return password_reset.forgot_password_submit(request)


class AuthCaptchaChallengeAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthCaptchaChallengeResponseSerializer

    @extend_schema(responses=AuthCaptchaChallengeResponseSerializer)
    def get(self, request):
        return password_reset.captcha_challenge(request)


class ForgotPasswordResetAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": ForgotPasswordResetSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=ForgotPasswordResetSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        return password_reset.forgot_password_reset(request)


class AuthWsTicketAPIView(SerializerAPIView):
    response_serializer_class = AuthTicketResponseSerializer

    @extend_schema(request=None, responses=AuthTicketResponseSerializer)
    def post(self, request):
        return AuthViewSet().ws_ticket(request)


class AuthDownloadTicketAPIView(SerializerAPIView):
    response_serializer_class = AuthTicketResponseSerializer

    @extend_schema(request=None, responses=AuthTicketResponseSerializer)
    def post(self, request):
        return AuthViewSet().download_ticket(request)


class NodeAuthAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": NodeAuthRequestSerializer}
    response_serializer_classes = {"post": AuthNodeLoginResponseSerializer}

    @extend_schema(request=NodeAuthRequestSerializer, responses=AuthNodeLoginResponseSerializer)
    def post(self, request):
        return NodeAuthViewSet().auth(request)


class NodeCaAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request):
        return node_pki.get_active_node_ca(request)


class NodeMethodPoliciesAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = [AllowAny]

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request):
        return node_pki.get_node_method_policies(request)


class NodeEnrollAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    request_serializer_classes = {"post": NodeEnrollSerializer}

    @extend_schema(request=NodeEnrollSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request):
        return node_pki.enroll_node_certificate(request)


class NodeRenewCertAPIView(SerializerAPIView):
    authentication_classes = []
    permission_classes = [AllowAny]
    request_serializer_classes = {"post": NodeRenewCertSerializer}

    @extend_schema(request=NodeRenewCertSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request):
        return node_pki.renew_node_certificate_internal(request)


class OtpBindSendEmailAPIView(SerializerAPIView):
    response_serializer_class = OtpEmailCodeResponseSerializer

    @extend_schema(responses=OtpEmailCodeResponseSerializer)
    def get(self, request):
        return otp_bind.send_email_code(request)

    @extend_schema(request=None, responses=OtpEmailCodeResponseSerializer)
    def post(self, request):
        return otp_bind.send_email_code(request)


class OtpBindVerifyEmailAPIView(SerializerAPIView):
    request_serializer_classes = {"post": OtpCodeSerializer}
    response_serializer_classes = {"post": OtpQrcodeResponseSerializer}

    @extend_schema(request=OtpCodeSerializer, responses=OtpQrcodeResponseSerializer)
    def post(self, request):
        return otp_bind.check_email_code(request)


class OtpBindAPIView(SerializerAPIView):
    request_serializer_classes = {"post": OtpCodeSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=OtpCodeSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        return otp_bind.bind_otp_check(request)


class OtpUnbindSendEmailAPIView(SerializerAPIView):
    response_serializer_class = OtpEmailCodeResponseSerializer

    @extend_schema(responses=OtpEmailCodeResponseSerializer)
    def get(self, request):
        return otp_unbind.send_email_code(request)

    @extend_schema(request=None, responses=OtpEmailCodeResponseSerializer)
    def post(self, request):
        return otp_unbind.send_email_code(request)


class OtpUnbindAPIView(SerializerAPIView):
    request_serializer_classes = {"post": OtpCodeSerializer}
    response_serializer_classes = {"post": OtpUnbindResponseSerializer}

    @extend_schema(request=OtpCodeSerializer, responses=OtpUnbindResponseSerializer)
    def post(self, request):
        return otp_unbind.unbind_otp(request)


class OtpVerifyAPIView(SerializerAPIView):
    query_serializer_classes = {"get": OtpVerifyQuerySerializer}
    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(parameters=[OtpVerifyQuerySerializer], responses=AuthMessageResponseSerializer)
    def get(self, request):
        return otp.check_otp_input(request)


class TwoFactorStateAPIView(SerializerAPIView):
    response_serializer_class = TwoFactorStateResponseSerializer

    @extend_schema(responses=TwoFactorStateResponseSerializer)
    def get(self, request):
        return two_factor.state(request)


class TwoFactorProvidersAPIView(SerializerAPIView):
    response_serializer_class = TwoFactorProvidersResponseSerializer

    @extend_schema(responses=TwoFactorProvidersResponseSerializer)
    def get(self, request):
        return two_factor.providers(request)


class TwoFactorBindStartAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TwoFactorBindStartSerializer}
    response_serializer_classes = {"post": OtpQrcodeResponseSerializer}

    @extend_schema(request=TwoFactorBindStartSerializer, responses=OtpQrcodeResponseSerializer)
    def post(self, request):
        return two_factor.bind_start(request)


class TwoFactorBindConfirmAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TwoFactorCodeSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=TwoFactorCodeSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        return two_factor.bind_confirm(request)


class TwoFactorUnbindAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TwoFactorCodeSerializer}
    response_serializer_classes = {"post": OtpUnbindResponseSerializer}

    @extend_schema(request=TwoFactorCodeSerializer, responses=OtpUnbindResponseSerializer)
    def post(self, request):
        return two_factor.unbind(request)


class TwoFactorVerifyAPIView(SerializerAPIView):
    query_serializer_classes = {"get": OtpVerifyQuerySerializer}
    request_serializer_classes = {"post": TwoFactorCodeSerializer}
    response_serializer_classes = {"get": AuthMessageResponseSerializer, "post": AuthMessageResponseSerializer}

    @extend_schema(parameters=[OtpVerifyQuerySerializer], responses=AuthMessageResponseSerializer)
    def get(self, request):
        return two_factor.verify(request)

    @extend_schema(request=TwoFactorCodeSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        return two_factor.verify(request)


class TwoFactorChallengeAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TwoFactorChallengeSerializer}
    response_serializer_classes = {"post": TwoFactorChallengeResponseSerializer}

    @extend_schema(request=TwoFactorChallengeSerializer, responses=TwoFactorChallengeResponseSerializer)
    def post(self, request):
        return two_factor.challenge(request)


class TwoFactorRecoveryCodesGenerateAPIView(SerializerAPIView):
    request_serializer_classes = {"post": TwoFactorRecoveryGenerateSerializer}
    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(request=TwoFactorRecoveryGenerateSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        return two_factor.recovery_codes_generate(request)


class TwoFactorRecoveryCodesListAPIView(SerializerAPIView):
    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(responses=AuthMessageResponseSerializer)
    def get(self, request):
        return two_factor.recovery_codes_list(request)
