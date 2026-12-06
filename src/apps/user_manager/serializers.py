from rest_framework import serializers
from src.apps.user_manager.util.userUtils import is_valid_phone, normalize_phone
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


def _validate_phone_field(value):
    normalized = normalize_phone(value)
    if normalized and not is_valid_phone(normalized):
        raise serializers.ValidationError("手机号格式不正确，请输入有效手机号（支持国际区号如 +8613800138000）")
    return normalized or ""


class UserListQuerySerializer(serializers.Serializer):
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="用户列表页码")
    pageSize = serializers.IntegerField(required=False, default=20, min_value=1, help_text="用户列表每页数量")
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="用户名/邮箱搜索关键词")


class PasswordResetRequestListQuerySerializer(serializers.Serializer):
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="密码重置请求页码")
    pageSize = serializers.IntegerField(
        required=False,
        default=20,
        min_value=1,
        max_value=DEFAULT_MAX_PAGE_SIZE,
        help_text="每页密码重置请求数量",
    )


class UserCreateSerializer(serializers.Serializer):
    userName = serializers.CharField(required=False, allow_blank=True, help_text="新用户用户名")
    realName = serializers.CharField(required=False, allow_blank=True, allow_null=True, default="", help_text="新用户真实姓名")
    email = serializers.EmailField(required=False, allow_blank=True, allow_null=True, default="", help_text="新用户邮箱")
    phone = serializers.CharField(required=False, allow_blank=True, allow_null=True, default="", max_length=32, validators=[_validate_phone_field], help_text="新用户手机号")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="新用户密码")
    encrypted_password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="ML-KEM-1024 加密后的新用户密码")
    disable = serializers.BooleanField(required=False, allow_null=True, default=False, help_text="是否禁用新用户")
    groupIds = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        required=False,
        allow_empty=True,
        help_text="新用户权限组 ID 列表（支持多组）",
    )
    maxLoginDevices = serializers.IntegerField(required=False, default=3, min_value=1, max_value=50, help_text="同时登录设备上限")


class UserUpdateDataSerializer(serializers.Serializer):
    userName = serializers.CharField(required=False, allow_blank=True, help_text="更新后的用户名")
    realName = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="更新后的真实姓名")
    email = serializers.EmailField(required=False, allow_blank=True, allow_null=True, help_text="更新后的邮箱")
    phone = serializers.CharField(required=False, allow_blank=True, allow_null=True, max_length=32, validators=[_validate_phone_field], help_text="更新后的手机号")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="更新后的密码")
    encrypted_password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="ML-KEM-1024 加密后的更新密码")
    groupIds = serializers.ListField(
        child=serializers.IntegerField(min_value=1),
        required=False,
        allow_empty=True,
        help_text="更新后的权限组 ID 列表（支持多组）",
    )
    disable = serializers.BooleanField(required=False, allow_null=True, help_text="是否禁用该用户")
    maxLoginDevices = serializers.IntegerField(required=False, min_value=1, max_value=50, help_text="同时登录设备上限")


class UserUpdateSerializer(serializers.Serializer):
    id = serializers.IntegerField(required=False, help_text="待更新用户 ID")
    data = UserUpdateDataSerializer(required=True, help_text="用户更新内容")


class UserDeleteSerializer(serializers.Serializer):
    id = serializers.IntegerField(required=False, help_text="待删除用户 ID")
    code = serializers.CharField(required=False, allow_blank=False, help_text="删除用户二次验证凭证")

    def validate(self, attrs):
        request = self.context.get("request")
        query_code = request.query_params.get("code") if request is not None else None
        if not attrs.get("code") and query_code is None:
            raise serializers.ValidationError("参数不完整")
        return attrs


class CurrentUserUpdateDataSerializer(serializers.Serializer):
    userName = serializers.CharField(required=False, allow_blank=True, help_text="当前用户新用户名")
    email = serializers.EmailField(required=False, allow_blank=True, allow_null=True, help_text="当前用户新邮箱")
    phone = serializers.CharField(required=False, allow_blank=True, allow_null=True, max_length=32, validators=[_validate_phone_field], help_text="当前用户新手机号")


class CurrentUserUpdateSerializer(serializers.Serializer):
    data = CurrentUserUpdateDataSerializer(required=False, help_text="当前用户资料更新内容")


class CurrentUserPasswordDataSerializer(serializers.Serializer):
    oldPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="当前用户旧密码")
    newPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="当前用户新密码")
    oldEncryptedPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="ML-KEM-1024 加密后的当前用户旧密码")
    newEncryptedPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="ML-KEM-1024 加密后的当前用户新密码")
    code = serializers.CharField(required=False, allow_blank=True, help_text="修改密码二次验证凭证")


class CurrentUserPasswordSerializer(serializers.Serializer):
    data = CurrentUserPasswordDataSerializer(required=False, help_text="当前用户密码修改内容")


class AvatarUploadDataSerializer(serializers.Serializer):
    avatarImg = serializers.CharField(required=False, allow_blank=True, help_text="头像图片 Base64 内容")
    avatarHash = serializers.CharField(required=False, allow_blank=True, help_text="头像图片哈希")


class AvatarUploadSerializer(serializers.Serializer):
    data = AvatarUploadDataSerializer(required=False, help_text="头像上传内容")


class InitSendEmailQuerySerializer(serializers.Serializer):
    email = serializers.EmailField(required=False, allow_blank=True, help_text="初始化管理员邮箱")


class InitSaveSerializer(serializers.Serializer):
    email = serializers.EmailField(required=False, allow_blank=True, help_text="初始化管理员邮箱")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="初始化管理员密码")
    verify_code = serializers.CharField(required=False, allow_blank=True, help_text="初始化邮箱验证码")
    user_name = serializers.CharField(required=False, allow_blank=True, min_length=3, max_length=20, help_text="初始化管理员用户名")


class InitCheckOtpQuerySerializer(serializers.Serializer):
    code = serializers.CharField(required=True, allow_blank=False, help_text="初始化二次验证凭证")


class UserListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    id = serializers.IntegerField(help_text="用户 ID")
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="用户名")
    realName = serializers.CharField(allow_blank=True, allow_null=True, help_text="真实姓名")
    email = serializers.CharField(allow_blank=True, allow_null=True, help_text="邮箱")
    phone = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="手机号")
    createdAt = serializers.DateTimeField(allow_null=True, help_text="用户创建时间")
    lastLoginTime = serializers.DateTimeField(allow_null=True, help_text="最近登录时间")
    lastLoginIP = serializers.CharField(allow_blank=True, allow_null=True, help_text="最近登录 IP")
    roleId = serializers.IntegerField(allow_null=True, help_text="角色 ID")
    roleName = serializers.CharField(allow_blank=True, allow_null=True, help_text="角色名称")
    permissionGroupID = serializers.IntegerField(allow_null=True, help_text="权限组 ID")
    permissionGroupName = serializers.CharField(allow_blank=True, allow_null=True, help_text="权限组名称")
    disable = serializers.BooleanField(help_text="用户是否禁用")
    maxLoginDevices = serializers.IntegerField(help_text="同时登录设备上限")


class UserListDataSerializer(PaginationDataSerializer):
    list = UserListItemSerializer(many=True, help_text="用户分页数据")


class PasswordResetRequestListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    id = serializers.CharField(help_text="密码重置请求 ID")
    userId = serializers.IntegerField(help_text="用户 ID")
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="用户名")
    realName = serializers.CharField(allow_blank=True, allow_null=True, help_text="真实姓名")
    email = serializers.CharField(allow_blank=True, allow_null=True, help_text="邮箱")
    requestIp = serializers.CharField(allow_blank=True, allow_null=True, help_text="申请 IP")
    status = serializers.CharField(help_text="请求状态")
    createdAt = serializers.DateTimeField(help_text="申请时间")
    expiresAt = serializers.DateTimeField(help_text="过期时间")


class PasswordResetRequestListDataSerializer(PaginationDataSerializer):
    list = PasswordResetRequestListItemSerializer(many=True, help_text="密码重置请求分页数据")


class UserDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    id = serializers.IntegerField(help_text="用户 ID")
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="用户名")
    realName = serializers.CharField(allow_blank=True, allow_null=True, help_text="真实姓名")
    email = serializers.CharField(allow_blank=True, allow_null=True, help_text="邮箱")
    phone = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="手机号")
    roleId = serializers.IntegerField(allow_null=True, required=False, help_text="角色 ID")
    roleName = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="角色名称")
    permissionId = serializers.IntegerField(allow_null=True, required=False, help_text="权限组 ID")
    permissionName = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="权限组名称")
    disable = serializers.BooleanField(required=False, help_text="用户是否禁用")
    maxLoginDevices = serializers.IntegerField(required=False, help_text="同时登录设备上限")


class UserPermissionDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    roleId = serializers.IntegerField(allow_null=True, help_text="角色 ID")
    roleName = serializers.CharField(allow_blank=True, allow_null=True, help_text="角色名称")
    permissionId = serializers.IntegerField(allow_null=True, help_text="用户权限组 ID")
    permissionName = serializers.CharField(allow_blank=True, allow_null=True, help_text="用户权限组名称")


class CurrentUserDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    id = serializers.IntegerField(help_text="当前用户 ID")
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="当前用户名")
    realName = serializers.CharField(allow_blank=True, allow_null=True, help_text="当前用户真实姓名")
    enableOTP = serializers.BooleanField(help_text="兼容字段：当前用户是否启用二次验证")
    enable2FA = serializers.BooleanField(required=False, help_text="当前用户是否启用二次验证")
    twoFactorMethods = serializers.ListField(child=serializers.DictField(), required=False, help_text="当前用户已绑定二次验证方式")
    email = serializers.CharField(allow_blank=True, allow_null=True, help_text="当前用户邮箱")
    phone = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="当前用户手机号")
    avatar = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="当前用户头像引用")
    group = serializers.CharField(allow_blank=True, allow_null=True, help_text="当前用户权限组名称")
    roleId = serializers.IntegerField(allow_null=True, required=False, help_text="当前用户角色 ID")
    roleIds = serializers.ListField(child=serializers.IntegerField(help_text="角色 ID"), allow_empty=True, allow_null=True, required=False, help_text="当前用户角色 ID 列表")
    roleName = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="当前用户角色名称")
    permissions = serializers.ListField(child=serializers.CharField(help_text="权限编码"), allow_empty=True, allow_null=True, help_text="当前用户权限编码列表")
    maxLoginDevices = serializers.IntegerField(required=False, help_text="当前用户同时登录设备上限")


class LoginDeviceItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    sessionId = serializers.CharField(help_text="登录设备会话 ID")
    deviceName = serializers.CharField(allow_blank=True, help_text="设备名")
    loginIp = serializers.CharField(allow_null=True, allow_blank=True, help_text="登录 IP")
    loginAt = serializers.DateTimeField(help_text="登录时间")
    lastSeenAt = serializers.DateTimeField(help_text="最后在线时间")
    current = serializers.BooleanField(help_text="是否为当前设备")


class LoginDeviceListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    devices = LoginDeviceItemSerializer(many=True, help_text="当前用户活跃登录设备")


class CurrentUserUpdateDataSerializerOut(PassthroughRepresentationMixin, serializers.Serializer):
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="更新后的当前用户名")
    realName = serializers.CharField(allow_blank=True, allow_null=True, help_text="更新后的当前用户真实姓名")
    email = serializers.CharField(allow_blank=True, allow_null=True, help_text="更新后的当前用户邮箱")
    phone = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="更新后的当前用户手机号")


class InitEmailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    interval = serializers.IntegerField(required=False, help_text="初始化邮箱验证码重发间隔秒数")


class InitOtpDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    qrcode = serializers.CharField(required=False, allow_blank=True, help_text="初始化二次验证二维码内容")
    method = serializers.CharField(required=False, allow_blank=True, help_text="二次验证方式 ID")
    secret = serializers.CharField(required=False, allow_blank=True, help_text="可选明文密钥")


UserListResponseSerializer = response_serializer(
    "UserListResponseSerializer",
    UserListDataSerializer,
    data_help_text="用户分页列表数据",
    module=__name__,
)
PasswordResetRequestListResponseSerializer = response_serializer(
    "PasswordResetRequestListResponseSerializer",
    PasswordResetRequestListDataSerializer,
    data_help_text="密码重置请求分页列表数据",
    module=__name__,
)
UserDetailResponseSerializer = response_serializer(
    "UserDetailResponseSerializer",
    UserDetailDataSerializer,
    data_help_text="单个用户详情数据",
    module=__name__,
)
UserPermissionResponseSerializer = response_serializer(
    "UserPermissionResponseSerializer",
    UserPermissionDataSerializer,
    data_help_text="用户所属权限组信息",
    module=__name__,
)
CurrentUserResponseSerializer = response_serializer(
    "CurrentUserResponseSerializer",
    CurrentUserDataSerializer,
    data_help_text="当前登录用户资料与权限信息",
    module=__name__,
)
CurrentUserUpdateResponseSerializer = response_serializer(
    "CurrentUserUpdateResponseSerializer",
    CurrentUserUpdateDataSerializerOut,
    data_help_text="当前用户资料更新后的数据",
    module=__name__,
)
LoginDeviceListResponseSerializer = response_serializer(
    "LoginDeviceListResponseSerializer",
    LoginDeviceListDataSerializer,
    data_help_text="当前用户登录设备列表",
    module=__name__,
)
UserMessageResponseSerializer = response_serializer(
    "UserMessageResponseSerializer",
    data_field=serializers.CharField(required=False, allow_blank=True, help_text="用户操作提示消息"),
    module=__name__,
)
InitEmailResponseSerializer = response_serializer(
    "InitEmailResponseSerializer",
    InitEmailDataSerializer,
    data_help_text="初始化邮箱验证码发送间隔信息",
    module=__name__,
)
InitOtpResponseSerializer = response_serializer(
    "InitOtpResponseSerializer",
    InitOtpDataSerializer,
    data_help_text="初始化管理员 OTP 绑定二维码数据",
    module=__name__,
)
