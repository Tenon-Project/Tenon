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
    """返回活跃 ML-KEM-1024 公钥包的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthPublicKeyResponseSerializer

    @extend_schema(responses=AuthPublicKeyResponseSerializer)
    def get(self, request):
        """返回用于密码加密传输的公钥包。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            包含活跃公钥包的 API 响应。
        """
        return AuthViewSet().public_key(request)


class AuthLoginAPIView(SerializerAPIView):
    """处理用户登录认证的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": LoginSerializer}
    response_serializer_classes = {"post": AuthLoginResponseSerializer}

    @extend_schema(request=LoginSerializer, responses=AuthLoginResponseSerializer)
    def post(self, request):
        """校验用户身份并签发访问令牌与刷新令牌。

        Args:
            request: 携带登录凭据的 DRF 请求对象。

        Returns:
            成功时返回令牌与用户信息，失败时返回错误响应。
        """
        return AuthViewSet().login(request)


class AuthLogoutAPIView(SerializerAPIView):
    """处理用户退出登录与会话撤销的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(request=None, responses=AuthMessageResponseSerializer)
    def post(self, request):
        """撤销调用方会话或拉黑旧版令牌。

        Args:
            request: 携带可选 Bearer 令牌的 DRF 请求对象。

        Returns:
            确认退出登录的 API 响应。
        """
        return AuthViewSet().logout(request)


class AuthStatusAPIView(SerializerAPIView):
    """报告当前 JWT 认证状态的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthStatusResponseSerializer

    @extend_schema(responses=AuthStatusResponseSerializer)
    def get(self, request):
        """检查 Bearer 访问令牌是否有效。

        Args:
            request: 携带可选 Bearer 令牌的 DRF 请求对象。

        Returns:
            包含认证状态与用户 ID 的 API 响应。
        """
        return AuthViewSet().status(request)


class AuthRefreshAPIView(SerializerAPIView):
    """使用刷新令牌轮换新 JWT 令牌对的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": RefreshTokenSerializer}
    response_serializer_classes = {"post": AuthTokenPairResponseSerializer}

    @extend_schema(request=RefreshTokenSerializer, responses=AuthTokenPairResponseSerializer)
    def post(self, request):
        """以有效刷新令牌换取新令牌对。

        Args:
            request: 携带刷新令牌的 DRF 请求对象。

        Returns:
            包含轮换后访问与刷新令牌的 API 响应。
        """
        return AuthViewSet().refresh(request)


class PasswordResetRequestAPIView(SerializerAPIView):
    """提交匿名密码重置申请的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": PasswordResetRequestSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=PasswordResetRequestSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        """提交忘记密码申请而不泄露账户是否存在。

        Args:
            request: 携带真实姓名与邮箱的 DRF 请求对象。

        Returns:
            通用成功响应或验证码/限流错误响应。
        """
        return password_reset.forgot_password_submit(request)


class AuthCaptchaChallengeAPIView(SerializerAPIView):
    """为匿名认证入口提供人机验证 Challenge 的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    response_serializer_class = AuthCaptchaChallengeResponseSerializer

    @extend_schema(responses=AuthCaptchaChallengeResponseSerializer)
    def get(self, request):
        """获取当前生效的人机验证 Challenge 载荷。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            包含 Challenge 或错误信息的 API 响应。
        """
        return password_reset.captcha_challenge(request)


class ForgotPasswordResetAPIView(SerializerAPIView):
    """凭邮箱验证码完成密码重置的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": ForgotPasswordResetSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=ForgotPasswordResetSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        """凭已审批的邮箱验证码重置密码。

        Args:
            request: 携带用户名、验证码与新密码的 DRF 请求对象。

        Returns:
            指示重置成功或失败的 API 响应。
        """
        return password_reset.forgot_password_reset(request)


class AuthWsTicketAPIView(SerializerAPIView):
    """签发 WebSocket 与 SSE 一次性票据的 API 视图。"""

    response_serializer_class = AuthTicketResponseSerializer

    @extend_schema(request=None, responses=AuthTicketResponseSerializer)
    def post(self, request):
        """签发短期 WebSocket 或 SSE 访问票据。

        Args:
            request: 携带可选 path/purpose/session_id 的已认证 DRF 请求对象。

        Returns:
            包含已签发票据与 TTL 的 API 响应。
        """
        return AuthViewSet().ws_ticket(request)


class AuthDownloadTicketAPIView(SerializerAPIView):
    """签发文件下载一次性票据的 API 视图。"""

    response_serializer_class = AuthTicketResponseSerializer

    @extend_schema(request=None, responses=AuthTicketResponseSerializer)
    def post(self, request):
        """签发可选绑定路径的短期下载票据。

        Args:
            request: 携带可选目标路径的已认证 DRF 请求对象。

        Returns:
            包含已签发票据与 TTL 的 API 响应。
        """
        return AuthViewSet().download_ticket(request)


class NodeAuthAPIView(SerializerAPIView):
    """通过 mTLS 绑定与 HMAC 签名认证节点的 API 视图。"""

    authentication_classes = []
    permission_classes = []
    request_serializer_classes = {"post": NodeAuthRequestSerializer}
    response_serializer_classes = {"post": AuthNodeLoginResponseSerializer}

    @extend_schema(request=NodeAuthRequestSerializer, responses=AuthNodeLoginResponseSerializer)
    def post(self, request):
        """认证节点并签发节点 JWT。

        Args:
            request: 携带节点 HMAC 认证字段的 DRF 请求对象。

        Returns:
            包含节点令牌与服务端名称的 API 响应。
        """
        return NodeAuthViewSet().auth(request)


class NodeCaAPIView(SerializerAPIView):
    """暴露当前活跃节点 CA 证书供发现使用的 API 视图。"""

    authentication_classes = []
    permission_classes = [AllowAny]

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request):
        """返回活跃节点 CA 的 PEM 与 SHA-256 指纹。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            包含 CA 证书详情的 API 响应。
        """
        return node_pki.get_active_node_ca(request)


class NodeMethodPoliciesAPIView(SerializerAPIView):
    """向网关提供生成节点 RPC 方法策略的内部 API 视图。"""

    authentication_classes = []
    permission_classes = [AllowAny]

    @extend_schema(responses=OpenApiTypes.OBJECT)
    def get(self, request):
        """向已认证网关返回由 proto 生成的节点 RPC 策略。

        Args:
            request: 携带网关内部密钥头的 DRF 请求对象。

        Returns:
            包含生成 RPC 方法策略的 JSON 响应（或 304）。
        """
        return node_pki.get_node_method_policies(request)


class NodeEnrollAPIView(SerializerAPIView):
    """注册节点并签发 mTLS 客户端证书的 API 视图。"""

    authentication_classes = []
    permission_classes = [AllowAny]
    request_serializer_classes = {"post": NodeEnrollSerializer}

    @extend_schema(request=NodeEnrollSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request):
        """使用引导令牌或 HMAC 证明注册节点。

        Args:
            request: 携带节点 UUID、CSR 与证明字段的 DRF 请求对象。

        Returns:
            包含已签发证书材料的 API 响应。
        """
        return node_pki.enroll_node_certificate(request)


class NodeRenewCertAPIView(SerializerAPIView):
    """续期已有节点 mTLS 证书的网关内部 API 视图。"""

    authentication_classes = []
    permission_classes = [AllowAny]
    request_serializer_classes = {"post": NodeRenewCertSerializer}

    @extend_schema(request=NodeRenewCertSerializer, responses=OpenApiTypes.OBJECT)
    def post(self, request):
        """在网关内部密钥校验通过后续期节点 mTLS 证书。

        Args:
            request: 携带网关密钥头与 CSR 载荷的 DRF 请求对象。

        Returns:
            包含续期证书材料的 API 响应。
        """
        return node_pki.renew_node_certificate_internal(request)


class OtpBindSendEmailAPIView(SerializerAPIView):
    """发送 OTP 绑定邮箱验证码的 API 视图。"""

    response_serializer_class = OtpEmailCodeResponseSerializer

    @extend_schema(responses=OtpEmailCodeResponseSerializer)
    def get(self, request):
        """通过 GET 发送 OTP 绑定邮箱验证码。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            描述邮件发送结果的 API 响应。
        """
        return otp_bind.send_email_code(request)

    @extend_schema(request=None, responses=OtpEmailCodeResponseSerializer)
    def post(self, request):
        """通过 POST 发送 OTP 绑定邮箱验证码。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            描述邮件发送结果的 API 响应。
        """
        return otp_bind.send_email_code(request)


class OtpBindVerifyEmailAPIView(SerializerAPIView):
    """校验绑定邮箱验证码并返回绑定材料的 API 视图。"""

    request_serializer_classes = {"post": OtpCodeSerializer}
    response_serializer_classes = {"post": OtpQrcodeResponseSerializer}

    @extend_schema(request=OtpCodeSerializer, responses=OtpQrcodeResponseSerializer)
    def post(self, request):
        """校验绑定邮箱验证码并启动 TOTP 注册。

        Args:
            request: 携带邮箱验证码的已认证 DRF 请求对象。

        Returns:
            包含二维码与绑定元数据的 API 响应。
        """
        return otp_bind.check_email_code(request)


class OtpBindAPIView(SerializerAPIView):
    """确认 OTP 令牌绑定的 API 视图。"""

    request_serializer_classes = {"post": OtpCodeSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=OtpCodeSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        """使用提交的验证码确认 OTP 绑定。

        Args:
            request: 携带 OTP 验证码的已认证 DRF 请求对象。

        Returns:
            指示绑定成功或失败的 API 响应。
        """
        return otp_bind.bind_otp_check(request)


class OtpUnbindSendEmailAPIView(SerializerAPIView):
    """发送 OTP 解绑邮箱验证码的 API 视图。"""

    response_serializer_class = OtpEmailCodeResponseSerializer

    @extend_schema(responses=OtpEmailCodeResponseSerializer)
    def get(self, request):
        """通过 GET 发送 OTP 解绑邮箱验证码。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            描述邮件发送结果的 API 响应。
        """
        return otp_unbind.send_email_code(request)

    @extend_schema(request=None, responses=OtpEmailCodeResponseSerializer)
    def post(self, request):
        """通过 POST 发送 OTP 解绑邮箱验证码。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            描述邮件发送结果的 API 响应。
        """
        return otp_unbind.send_email_code(request)


class OtpUnbindAPIView(SerializerAPIView):
    """校验解绑邮箱验证码并移除 OTP 绑定的 API 视图。"""

    request_serializer_classes = {"post": OtpCodeSerializer}
    response_serializer_classes = {"post": OtpUnbindResponseSerializer}

    @extend_schema(request=OtpCodeSerializer, responses=OtpUnbindResponseSerializer)
    def post(self, request):
        """校验解绑邮箱验证码并解绑 TOTP。

        Args:
            request: 携带邮箱验证码的已认证 DRF 请求对象。

        Returns:
            确认解绑或返回失败的 API 响应。
        """
        return otp_unbind.unbind_otp(request)


class OtpVerifyAPIView(SerializerAPIView):
    """通过查询参数校验用户提交 OTP 码的 API 视图。"""

    query_serializer_classes = {"get": OtpVerifyQuerySerializer}
    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(parameters=[OtpVerifyQuerySerializer], responses=AuthMessageResponseSerializer)
    def get(self, request):
        """检查查询字符串中提供的 OTP 码。

        Args:
            request: 携带 ``code`` 查询参数的已认证 DRF 请求对象。

        Returns:
            指示校验成功或失败的 API 响应。
        """
        return otp.check_otp_input(request)


class TwoFactorStateAPIView(SerializerAPIView):
    """返回当前用户二次验证状态的 API 视图。"""

    response_serializer_class = TwoFactorStateResponseSerializer

    @extend_schema(responses=TwoFactorStateResponseSerializer)
    def get(self, request):
        """获取当前用户的 2FA 状态及信任窗剩余秒数。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            包含 2FA 状态详情的 API 响应。
        """
        return two_factor.state(request)


class TwoFactorProvidersAPIView(SerializerAPIView):
    """列出已注册二次验证服务商的 API 视图。"""

    response_serializer_class = TwoFactorProvidersResponseSerializer

    @extend_schema(responses=TwoFactorProvidersResponseSerializer)
    def get(self, request):
        """返回已注册的 2FA 服务商列表。

        Args:
            request: 携带可选 ``include_disabled`` 标志的 DRF 请求对象。

        Returns:
            包含服务商元数据的 API 响应。
        """
        return two_factor.providers(request)


class TwoFactorBindStartAPIView(SerializerAPIView):
    """启动二次验证方式绑定的 API 视图。"""

    request_serializer_classes = {"post": TwoFactorBindStartSerializer}
    response_serializer_classes = {"post": OtpQrcodeResponseSerializer}

    @extend_schema(request=TwoFactorBindStartSerializer, responses=OtpQrcodeResponseSerializer)
    def post(self, request):
        """启动指定二次验证方式的绑定流程。

        Args:
            request: 指定目标方式的已认证 DRF 请求对象。

        Returns:
            包含绑定材料的 API 响应。
        """
        return two_factor.bind_start(request)


class TwoFactorBindConfirmAPIView(SerializerAPIView):
    """确认二次验证方式绑定的 API 视图。"""

    request_serializer_classes = {"post": TwoFactorCodeSerializer}
    response_serializer_classes = {"post": AuthMessageResponseSerializer}

    @extend_schema(request=TwoFactorCodeSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        """使用验证码确认绑定。

        Args:
            request: 携带验证方式与验证码的已认证 DRF 请求对象。

        Returns:
            确认绑定完成的 API 响应。
        """
        return two_factor.bind_confirm(request)


class TwoFactorUnbindAPIView(SerializerAPIView):
    """解绑二次验证方式的 API 视图。"""

    request_serializer_classes = {"post": TwoFactorCodeSerializer}
    response_serializer_classes = {"post": OtpUnbindResponseSerializer}

    @extend_schema(request=TwoFactorCodeSerializer, responses=OtpUnbindResponseSerializer)
    def post(self, request):
        """校验验证码、解绑二次验证方式并吊销信任窗。

        Args:
            request: 携带验证方式与验证码的已认证 DRF 请求对象。

        Returns:
            报告解绑结果的 API 响应。
        """
        return two_factor.unbind(request)


class TwoFactorVerifyAPIView(SerializerAPIView):
    """校验二次验证码并授予 step-up 信任窗的 API 视图。"""

    query_serializer_classes = {"get": OtpVerifyQuerySerializer}
    request_serializer_classes = {"post": TwoFactorCodeSerializer}
    response_serializer_classes = {"get": AuthMessageResponseSerializer, "post": AuthMessageResponseSerializer}

    @extend_schema(parameters=[OtpVerifyQuerySerializer], responses=AuthMessageResponseSerializer)
    def get(self, request):
        """校验通过查询参数提交的二次验证码。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            成功时返回包含剩余信任窗秒数的 API 响应。
        """
        return two_factor.verify(request)

    @extend_schema(request=TwoFactorCodeSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        """校验通过请求体提交的二次验证码。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            成功时返回包含剩余信任窗秒数的 API 响应。
        """
        return two_factor.verify(request)


class TwoFactorChallengeAPIView(SerializerAPIView):
    """触发下发二次验证 challenge 的 API 视图。"""

    request_serializer_classes = {"post": TwoFactorChallengeSerializer}
    response_serializer_classes = {"post": TwoFactorChallengeResponseSerializer}

    @extend_schema(request=TwoFactorChallengeSerializer, responses=TwoFactorChallengeResponseSerializer)
    def post(self, request):
        """为当前用户发送 2FA challenge。

        Args:
            request: 携带方式与用途的已认证 DRF 请求对象。

        Returns:
            指示是否需要并已发送 challenge 的 API 响应。
        """
        return two_factor.challenge(request)


class TwoFactorRecoveryCodesGenerateAPIView(SerializerAPIView):
    """通过 step-up 验证重新生成 2FA 恢复码的 API 视图。"""

    request_serializer_classes = {"post": TwoFactorRecoveryGenerateSerializer}
    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(request=TwoFactorRecoveryGenerateSerializer, responses=AuthMessageResponseSerializer)
    def post(self, request):
        """生成一组新的 2FA 恢复码。

        Args:
            request: 携带密码与 OTP/恢复码的已认证 DRF 请求对象。

        Returns:
            包含新生成明文恢复码与数量的 API 响应。
        """
        return two_factor.recovery_codes_generate(request)


class TwoFactorRecoveryCodesListAPIView(SerializerAPIView):
    """返回剩余可用与总计 2FA 恢复码数量的 API 视图。"""

    response_serializer_class = AuthMessageResponseSerializer

    @extend_schema(responses=AuthMessageResponseSerializer)
    def get(self, request):
        """列出当前用户剩余可用恢复码数量。

        Args:
            request: 已认证的 DRF 请求对象。

        Returns:
            包含 ``remaining`` 与 ``total`` 计数的 API 响应。
        """
        return two_factor.recovery_codes_list(request)
