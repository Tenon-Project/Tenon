from rest_framework import serializers
from src.util.drf_serializers import RejectUnknownFieldsMixin
from src.util.response_serializers import PassthroughRepresentationMixin, response_serializer


class LoginSerializer(serializers.Serializer):
    """用户登录凭据、验证码与可选 2FA 请求序列化器。"""

    username = serializers.CharField(required=False, allow_blank=True, help_text="登录用户名")
    password = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="明文密码")
    encrypted_password = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="前端加密后的密码")
    otp_code = serializers.CharField(required=False, write_only=True, help_text="兼容字段：二次验证动态验证码")
    two_factor_code = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="二次验证动态验证码")
    two_factor_method = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="二次验证方式 ID")
    two_factor = serializers.JSONField(required=False, write_only=True, help_text="二次验证载荷")
    captcha = serializers.JSONField(required=False, write_only=True, help_text="登录验证码载荷")
    captcha_provider = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="验证码服务商")
    captcha_token = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="验证码 token")
    captcha_challenge_id = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="图形验证码 Challenge ID")
    captcha_answer = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="图形验证码答案")
    captcha_ticket = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="腾讯云验证码 ticket")
    captcha_randstr = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="腾讯云验证码 randstr")
    device_name = serializers.CharField(required=False, write_only=True, allow_blank=True, max_length=128, help_text="当前登录设备名")

    def validate(self, attrs):
        """校验用户名及至少一种密码字段已提供。

        Args:
            attrs: 反序列化后的请求载荷属性。

        Returns:
            校验后的属性字典。

        Raises:
            serializers.ValidationError: 缺少用户名或两种密码字段均为空时抛出。
        """
        if not attrs.get("username") or (not attrs.get("password") and not attrs.get("encrypted_password")):
            raise serializers.ValidationError("用户名或密码不能为空", code="MISSING_FIELDS")
        return attrs


class NodeAuthFieldsSerializer(serializers.Serializer):
    """定义节点 HMAC 认证共享字段的基础序列化器。"""

    node_name = serializers.CharField(required=False, allow_blank=True, help_text="节点名称")
    timestamp = serializers.CharField(required=False, allow_blank=True, help_text="HMAC 签名时间戳")
    signature = serializers.CharField(required=False, allow_blank=True, help_text="HMAC 签名")
    nonce = serializers.CharField(required=False, allow_blank=True, help_text="防重放随机数")


class NodeAuthSerializer(NodeAuthFieldsSerializer):
    """校验包含 nonce 在内的全部节点认证必填字段的序列化器。"""

    def validate(self, attrs: dict[str, str]) -> dict[str, str]:
        """校验节点认证必填字段（含 nonce 防重放）。

        Args:
            attrs: 反序列化后的节点认证属性。

        Returns:
            校验后的属性字典。

        Raises:
            serializers.ValidationError: 缺少任一必填认证字段时抛出。
        """
        if not attrs.get("node_name") or not attrs.get("timestamp") or not attrs.get("signature") or not attrs.get("nonce"):
            raise serializers.ValidationError("参数不完整")
        return attrs


class NodeAuthRequestSerializer(NodeAuthFieldsSerializer):
    """节点认证接口的 OpenAPI 请求模式序列化器。"""

    pass


class NodeEnrollSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """节点 mTLS 证书注册序列化器（支持 bootstrap_token 或 node_token HMAC-SHA512 证明）。"""

    node_uuid = serializers.UUIDField(required=True, help_text="节点 UUID")
    csr_pem = serializers.CharField(
        required=True,
        allow_blank=False,
        trim_whitespace=False,
        help_text="PEM 格式 X.509 CSR",
    )
    bootstrap_token = serializers.CharField(
        required=False,
        allow_blank=False,
        write_only=True,
        help_text="一次性引导令牌",
    )
    timestamp = serializers.CharField(required=False, allow_blank=False, help_text="HMAC 时间戳")
    nonce = serializers.CharField(required=False, allow_blank=False, help_text="防重放 nonce")
    signature = serializers.CharField(required=False, allow_blank=False, help_text="HMAC-SHA512 签名")

    def validate(self, attrs):
        """确保仅提供 bootstrap_token 或完整 HMAC 三元组之一。

        Args:
            attrs: 反序列化后的注册属性。

        Returns:
            校验后的属性字典。

        Raises:
            serializers.ValidationError: 同时提供、均未提供或 HMAC 字段不完整时抛出。
        """
        has_bootstrap = bool(attrs.get("bootstrap_token"))
        hmac_fields = ("timestamp", "nonce", "signature")
        provided_hmac = [field for field in hmac_fields if attrs.get(field)]
        if has_bootstrap and provided_hmac:
            raise serializers.ValidationError("bootstrap_token 与 HMAC 签名证明不能同时提供")
        if not has_bootstrap and len(provided_hmac) != len(hmac_fields):
            raise serializers.ValidationError("必须提供 bootstrap_token 或完整的 timestamp/nonce/signature")
        return attrs


class NodeRenewCertSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """网关内部调用的节点 mTLS 证书续期请求序列化器。"""

    node_uuid = serializers.UUIDField(required=True, help_text="节点 UUID")
    csr_pem = serializers.CharField(
        required=True,
        allow_blank=False,
        trim_whitespace=False,
        help_text="PEM 格式 X.509 CSR",
    )
    current_cert_serial = serializers.CharField(required=True, allow_blank=False, help_text="当前证书序列号")


class RefreshTokenSerializer(serializers.Serializer):
    """刷新访问令牌与刷新令牌对的请求序列化器。"""

    refresh = serializers.CharField(required=False, allow_blank=True, help_text="刷新令牌")

    def validate(self, attrs):
        """校验刷新令牌字段非空。

        Args:
            attrs: 反序列化后的刷新请求属性。

        Returns:
            校验后的属性字典。

        Raises:
            serializers.ValidationError: ``refresh`` 缺失或为空时抛出。
        """
        if not attrs.get("refresh"):
            raise serializers.ValidationError("刷新令牌不能为空", code="MISSING_REFRESH_TOKEN")
        return attrs


class PasswordResetRequestSerializer(serializers.Serializer):
    """匿名提交密码重置申请的请求序列化器。"""

    realName = serializers.CharField(required=False, allow_blank=True, help_text="真实姓名")
    email = serializers.EmailField(required=False, allow_blank=True, help_text="邮箱")
    captcha = serializers.JSONField(required=False, write_only=True, help_text="验证码载荷")


class ForgotPasswordResetSerializer(serializers.Serializer):
    """凭邮箱验证码重置密码的请求序列化器。"""

    username = serializers.CharField(required=False, allow_blank=True, help_text="用户名")
    code = serializers.CharField(required=False, allow_blank=True, help_text="邮箱验证码")
    new_password = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="新密码")


class OtpCodeSerializer(serializers.Serializer):
    """携带单个 OTP 验证码的请求序列化器。"""

    code = serializers.CharField(required=False, allow_blank=True, help_text="二次验证动态验证码")


class OtpVerifyQuerySerializer(serializers.Serializer):
    """二次验证码校验的查询参数序列化器。"""

    code = serializers.CharField(required=False, allow_blank=True, help_text="二次验证动态验证码")
    method = serializers.CharField(required=False, allow_blank=True, default="", help_text="二次验证方式 ID")
    #: 信任窗时长（秒）。0 表示仅本次；缺省时用服务端默认窗口，上限受
    #: 安全设置约束。前端按档位选择，不传任意秒数。
    trust_seconds = serializers.IntegerField(
        required=False, min_value=0, max_value=86400, help_text="免重复验证窗口（秒）",
    )


class TwoFactorCodeSerializer(serializers.Serializer):
    """携带二次验证方式、验证码与可选信任窗时长的请求序列化器。"""

    method = serializers.CharField(required=False, allow_blank=True, default="totp", help_text="二次验证方式 ID")
    code = serializers.CharField(required=False, allow_blank=True, help_text="二次验证动态验证码")
    #: 信任窗时长（秒）；语义同查询参数版本。
    trust_seconds = serializers.IntegerField(
        required=False, min_value=0, max_value=86400, help_text="免重复验证窗口（秒）",
    )


class TwoFactorBindStartSerializer(serializers.Serializer):
    """启动二次验证方式绑定的请求序列化器。"""

    method = serializers.CharField(required=False, allow_blank=True, default="totp", help_text="二次验证方式 ID")


class TwoFactorChallengeSerializer(serializers.Serializer):
    """触发二次验证 challenge 的请求序列化器。"""

    method = serializers.CharField(required=False, allow_blank=True, help_text="二次验证方式 ID")
    purpose = serializers.CharField(required=False, allow_blank=True, default="login", help_text="验证用途")


class TwoFactorRecoveryGenerateSerializer(serializers.Serializer):
    """生成 2FA 恢复码的请求序列化器（step-up 验证）。"""

    password = serializers.CharField(required=True, write_only=True, allow_blank=False, help_text="当前密码（step-up 验证）")
    otp_code = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="二次验证动态验证码")
    recovery_code = serializers.CharField(required=False, write_only=True, allow_blank=True, help_text="二次验证恢复码")


class AuthPublicKeyDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """ML-KEM-1024 公钥包响应载荷模式。"""

    algorithm = serializers.CharField(required=False, help_text="后量子混合传输算法标识")
    envelope_version = serializers.CharField(required=False, help_text="密文信封版本（pqc1）")
    key_id = serializers.CharField(required=False, help_text="KEM 公钥标识")
    public_key = serializers.CharField(help_text="ML-KEM-1024 原始公钥 Base64")
    expires_at = serializers.IntegerField(required=False, help_text="公钥推荐刷新时间戳")


class AuthLoginUserSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """登录响应中返回的用户信息载荷模式。"""

    id = serializers.IntegerField(help_text="用户 ID")
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="用户名")
    realName = serializers.CharField(allow_blank=True, allow_null=True, help_text="真实姓名")
    email = serializers.CharField(allow_blank=True, allow_null=True, help_text="邮箱")
    enableOTP = serializers.BooleanField(help_text="兼容字段：是否已启用二次验证")
    enable2FA = serializers.BooleanField(required=False, help_text="是否已启用二次验证")
    twoFactorMethods = serializers.ListField(child=serializers.DictField(), required=False, help_text="已绑定二次验证方式")
    group = serializers.CharField(allow_blank=True, allow_null=True, help_text="权限组名称")
    roleId = serializers.IntegerField(allow_null=True, required=False, help_text="角色 ID")
    roleIds = serializers.ListField(child=serializers.IntegerField(help_text="角色 ID"), allow_empty=True, required=False, help_text="角色 ID 列表")
    roleName = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="角色名称")
    permissionId = serializers.IntegerField(allow_null=True, required=False, help_text="权限组 ID")
    permissionName = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="权限组名称")
    permissions = serializers.ListField(child=serializers.CharField(help_text="权限编码"), allow_empty=True, help_text="权限编码列表")
    isNewUser = serializers.BooleanField(help_text="是否为新用户")


class AuthLoginDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """包含 JWT 令牌对与登录用户信息的响应载荷模式。"""

    access = serializers.CharField(help_text="访问令牌")
    refresh = serializers.CharField(help_text="刷新令牌")
    user = AuthLoginUserSerializer(help_text="登录用户信息")


class AuthTokenPairDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """访问令牌与刷新令牌对响应载荷模式。"""

    access = serializers.CharField(help_text="访问令牌")
    refresh = serializers.CharField(help_text="刷新令牌")


class AuthTicketDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """短期一次性票据响应载荷模式。"""

    ticket = serializers.CharField(help_text="短期一次性票据")
    expires = serializers.IntegerField(help_text="票据有效期秒数")


class AuthStatusDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """当前认证状态响应载荷模式。"""

    authenticated = serializers.BooleanField(help_text="是否已认证")
    user_id = serializers.IntegerField(help_text="当前用户 ID")


class AuthNodeLoginDataSerializer(AuthTokenPairDataSerializer):
    """节点认证成功响应载荷模式。"""

    server_name = serializers.CharField(allow_blank=True, allow_null=True, help_text="服务端名称")


class OtpEmailCodeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """OTP 邮箱验证码发送结果载荷模式。"""

    code_len = serializers.IntegerField(help_text="邮箱验证码长度")
    interval = serializers.IntegerField(required=False, help_text="邮箱验证码重发间隔秒数")


class OtpQrcodeDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """OTP 绑定二维码材料响应载荷模式。"""

    qrcode = serializers.CharField(help_text="OTP 绑定二维码内容")
    method = serializers.CharField(required=False, allow_blank=True, help_text="二次验证方式 ID")
    secret = serializers.CharField(required=False, allow_blank=True, help_text="可选明文密钥")


class OtpUnbindDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """OTP 解绑状态响应载荷模式。"""

    status = serializers.IntegerField(help_text="OTP 解绑业务状态")
    method = serializers.CharField(required=False, allow_blank=True, help_text="二次验证方式 ID")


class TwoFactorMethodDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """二次验证方式描述响应载荷模式。"""

    id = serializers.CharField(help_text="二次验证方式 ID")
    name = serializers.CharField(required=False, allow_blank=True, help_text="二次验证方式名称")
    type = serializers.CharField(required=False, allow_blank=True, help_text="二次验证方式类型")
    icon = serializers.CharField(required=False, allow_blank=True, help_text="图标")
    bound = serializers.BooleanField(required=False, help_text="是否已绑定")


class TwoFactorStateDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """当前用户二次验证状态响应载荷模式。"""

    enabled = serializers.BooleanField(help_text="二次验证核心是否启用")
    bound = serializers.BooleanField(help_text="当前用户是否已绑定二次验证")
    required = serializers.BooleanField(required=False, help_text="当前上下文是否要求二次验证")
    preferred_method = serializers.CharField(required=False, allow_blank=True, help_text="默认二次验证方式")
    methods = TwoFactorMethodDataSerializer(many=True, required=False, help_text="当前用户已绑定方式")
    available_methods = TwoFactorMethodDataSerializer(many=True, required=False, help_text="可用二次验证方式")


AuthPublicKeyResponseSerializer = response_serializer(
    "AuthPublicKeyResponseSerializer",
    AuthPublicKeyDataSerializer,
    data_help_text="登录加密使用的 ML-KEM-1024 公钥数据",
    module=__name__,
)
AuthLoginResponseSerializer = response_serializer(
    "AuthLoginResponseSerializer",
    AuthLoginDataSerializer,
    data_help_text="登录成功后的令牌与用户信息",
    module=__name__,
)
AuthTokenPairResponseSerializer = response_serializer(
    "AuthTokenPairResponseSerializer",
    AuthTokenPairDataSerializer,
    data_help_text="刷新后的访问令牌与刷新令牌",
    module=__name__,
)
AuthTicketResponseSerializer = response_serializer(
    "AuthTicketResponseSerializer",
    AuthTicketDataSerializer,
    data_help_text="短期一次性访问票据",
    module=__name__,
)
AuthStatusResponseSerializer = response_serializer(
    "AuthStatusResponseSerializer",
    AuthStatusDataSerializer,
    data_help_text="当前请求认证状态与用户标识",
    module=__name__,
)
AuthNodeLoginResponseSerializer = response_serializer(
    "AuthNodeLoginResponseSerializer",
    AuthNodeLoginDataSerializer,
    data_help_text="节点认证成功后的令牌与服务端名称",
    module=__name__,
)
OtpEmailCodeResponseSerializer = response_serializer(
    "OtpEmailCodeResponseSerializer",
    OtpEmailCodeDataSerializer,
    data_help_text="OTP 邮箱验证码发送结果信息",
    module=__name__,
)
OtpQrcodeResponseSerializer = response_serializer(
    "OtpQrcodeResponseSerializer",
    OtpQrcodeDataSerializer,
    data_help_text="OTP 绑定二维码数据",
    module=__name__,
)
OtpUnbindResponseSerializer = response_serializer(
    "OtpUnbindResponseSerializer",
    OtpUnbindDataSerializer,
    data_help_text="OTP 解绑业务状态数据",
    module=__name__,
)
TwoFactorStateResponseSerializer = response_serializer(
    "TwoFactorStateResponseSerializer",
    TwoFactorStateDataSerializer,
    data_help_text="当前用户二次验证状态",
    module=__name__,
)
TwoFactorProvidersResponseSerializer = response_serializer(
    "TwoFactorProvidersResponseSerializer",
    data_field=serializers.DictField(required=False, help_text="二次验证服务商列表"),
    data_help_text="二次验证服务商列表",
    module=__name__,
)
TwoFactorChallengeResponseSerializer = response_serializer(
    "TwoFactorChallengeResponseSerializer",
    PassthroughRepresentationMixin,
    data_field=serializers.DictField(help_text="Challenge 结果"),
    data_help_text="二次验证 Challenge 发送结果",
    module=__name__,
)
AuthMessageResponseSerializer = response_serializer(
    "AuthMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="提示消息"),
    module=__name__,
)
AuthCaptchaChallengeResponseSerializer = response_serializer(
    "AuthCaptchaChallengeResponseSerializer",
    data_field=serializers.DictField(required=False, help_text="验证码 Challenge"),
    module=__name__,
)
