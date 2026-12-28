from rest_framework import serializers
from src.apps.user_manager.util.userUtils import is_valid_phone, normalize_phone
from src.util.drf_serializers import RejectUnknownFieldsMixin
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE
from src.util.response_serializers import PaginationDataSerializer, PassthroughRepresentationMixin, response_serializer


def _validate_phone_field(value):
    """规范化并校验可选手机号序列化字段。

    Args:
        value: 请求输入中的原始手机号字符串。

    Returns:
        规范化后的手机号字符串；未设置时返回空字符串。

    Raises:
        serializers.ValidationError: 规范化后的值不符合手机号格式时抛出。
    """
    normalized = normalize_phone(value)
    if normalized and not is_valid_phone(normalized):
        raise serializers.ValidationError("手机号格式不正确，请输入有效手机号（支持国际区号如 +8613800138000）")
    return normalized or ""


class UserListQuerySerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """用于用户列表查询与筛选的查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="用户列表页码")
    pageSize = serializers.IntegerField(
        required=False,
        default=20,
        min_value=1,
        max_value=DEFAULT_MAX_PAGE_SIZE,
        help_text="用户列表每页数量",
    )
    search = serializers.CharField(required=False, allow_blank=True, default="", help_text="用户名/姓名/邮箱/手机号搜索关键词")
    status = serializers.ChoiceField(
        choices=("all", "enabled", "disabled"),
        required=False,
        default="all",
        help_text="按启用状态筛选（all/enabled/disabled）",
    )
    groupId = serializers.IntegerField(required=False, allow_null=True, min_value=1, help_text="按所属权限组 ID 筛选")
    sortBy = serializers.ChoiceField(
        choices=("id", "userName", "createdAt", "lastLoginTime"),
        required=False,
        default="id",
        help_text="排序字段",
    )
    sortOrder = serializers.ChoiceField(
        choices=("asc", "desc"),
        required=False,
        default="asc",
        help_text="排序方向（asc/desc）",
    )


class PasswordResetRequestListQuerySerializer(serializers.Serializer):
    """用于密码重置请求分页的查询参数序列化器。"""
    page = serializers.IntegerField(required=False, default=1, min_value=1, help_text="密码重置请求页码")
    pageSize = serializers.IntegerField(
        required=False,
        default=20,
        min_value=1,
        max_value=DEFAULT_MAX_PAGE_SIZE,
        help_text="每页密码重置请求数量",
    )


class UserCreateSerializer(serializers.Serializer):
    """创建新用户账户的请求体序列化器。"""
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


class UserUpdateDataSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """包含可修改用户属性的嵌套载荷序列化器。"""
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
    driftProfileRecipientId = serializers.IntegerField(
        required=False,
        allow_null=True,
        min_value=1,
        help_text="禁用用户时漂移检测配置移交目标用户 ID",
    )
    maxLoginDevices = serializers.IntegerField(required=False, min_value=1, max_value=50, help_text="同时登录设备上限")


class UserUpdateSerializer(serializers.Serializer):
    """更新现有用户的请求体序列化器。"""
    id = serializers.IntegerField(required=False, help_text="待更新用户 ID")
    data = UserUpdateDataSerializer(required=True, help_text="用户更新内容")


class UserDeleteSerializer(serializers.Serializer):
    """删除用户账户的请求体序列化器。"""
    id = serializers.IntegerField(required=False, help_text="待删除用户 ID")
    # 二次验证凭证可选：是否必须实核由 verify_two_factor 按操作者绑定态裁决
    # （未绑定免验、已绑定必须有效码），与节点删除/集群删除/改密同一口径。
    # 此处不得无条件要求 code，否则空码/缺码的 UI 删除请求会被 400 拦死。
    code = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="删除用户二次验证凭证（操作者已绑定二次验证时必填）")


class UserResetTwoFactorSerializer(RejectUnknownFieldsMixin, serializers.Serializer):
    """重置他人二次验证的请求体序列化器。"""
    code = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作者二次验证凭证")
    twoFactorCode = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="操作者二次验证凭证（兼容字段）")
    method = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="二次验证方式")
    twoFactorMethod = serializers.CharField(required=False, allow_blank=True, allow_null=True, help_text="二次验证方式（兼容字段）")


class CurrentUserUpdateDataSerializer(serializers.Serializer):
    """更新当前用户资料的嵌套载荷序列化器。"""
    userName = serializers.CharField(required=False, allow_blank=True, help_text="当前用户新用户名")
    email = serializers.EmailField(required=False, allow_blank=True, allow_null=True, help_text="当前用户新邮箱")
    phone = serializers.CharField(required=False, allow_blank=True, allow_null=True, max_length=32, validators=[_validate_phone_field], help_text="当前用户新手机号")


class CurrentUserUpdateSerializer(serializers.Serializer):
    """包装当前用户资料更新内容的请求体序列化器。"""
    data = CurrentUserUpdateDataSerializer(required=False, help_text="当前用户资料更新内容")


class CurrentUserPasswordDataSerializer(serializers.Serializer):
    """修改当前用户密码的嵌套载荷序列化器。"""
    oldPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="当前用户旧密码")
    newPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="当前用户新密码")
    oldEncryptedPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="ML-KEM-1024 加密后的当前用户旧密码")
    newEncryptedPassword = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="ML-KEM-1024 加密后的当前用户新密码")
    code = serializers.CharField(required=False, allow_blank=True, help_text="修改密码二次验证凭证")


class CurrentUserPasswordSerializer(serializers.Serializer):
    """包装当前用户密码修改数据的请求体序列化器。"""
    data = CurrentUserPasswordDataSerializer(required=False, help_text="当前用户密码修改内容")


class AvatarUploadDataSerializer(serializers.Serializer):
    """包含 Base64 头像数据与哈希的嵌套载荷序列化器。"""
    avatarImg = serializers.CharField(required=False, allow_blank=True, help_text="头像图片 Base64 内容")
    avatarHash = serializers.CharField(required=False, allow_blank=True, help_text="头像图片哈希")


class AvatarUploadSerializer(serializers.Serializer):
    """包装头像上传载荷数据的请求体序列化器。"""
    data = AvatarUploadDataSerializer(required=False, help_text="头像上传内容")


class InitSendEmailQuerySerializer(serializers.Serializer):
    """发送初始化邮箱验证码的查询参数序列化器。"""
    email = serializers.EmailField(required=False, allow_blank=True, help_text="初始化管理员邮箱")


class InitSaveSerializer(serializers.Serializer):
    """保存初始化管理员账户信息的请求体序列化器。"""
    email = serializers.EmailField(required=False, allow_blank=True, help_text="初始化管理员邮箱")
    password = serializers.CharField(required=False, allow_blank=True, write_only=True, help_text="初始化管理员密码")
    verify_code = serializers.CharField(required=False, allow_blank=True, help_text="初始化邮箱验证码")
    user_name = serializers.CharField(required=False, allow_blank=True, min_length=3, max_length=20, help_text="初始化管理员用户名")


class InitCheckOtpQuerySerializer(serializers.Serializer):
    """校验初始化 OTP 验证码的查询参数序列化器。"""
    code = serializers.CharField(required=True, allow_blank=False, help_text="初始化二次验证凭证")


class UserListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """列表接口中单条用户记录的响应项序列化器。"""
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
    """用户列表的分页响应载荷序列化器。"""
    list = UserListItemSerializer(many=True, help_text="用户分页数据")


class PasswordResetRequestListItemSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单条待审批密码重置请求的响应项序列化器。"""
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
    """密码重置请求列表的分页响应载荷序列化器。"""
    list = PasswordResetRequestListItemSerializer(many=True, help_text="密码重置请求分页数据")


class UserDetailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """单个用户详情的响应载荷序列化器。"""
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
    """用户所属权限组信息的响应载荷序列化器。"""
    roleId = serializers.IntegerField(allow_null=True, help_text="角色 ID")
    roleName = serializers.CharField(allow_blank=True, allow_null=True, help_text="角色名称")
    permissionId = serializers.IntegerField(allow_null=True, help_text="用户权限组 ID")
    permissionName = serializers.CharField(allow_blank=True, allow_null=True, help_text="用户权限组名称")


class CurrentUserDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """当前已认证用户资料与权限信息的响应载荷序列化器。"""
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
    """单条活跃登录设备会话的响应项序列化器。"""
    sessionId = serializers.CharField(help_text="登录设备会话 ID")
    deviceName = serializers.CharField(allow_blank=True, help_text="设备名")
    loginIp = serializers.CharField(allow_null=True, allow_blank=True, help_text="登录 IP")
    loginAt = serializers.DateTimeField(help_text="登录时间")
    lastSeenAt = serializers.DateTimeField(help_text="最后在线时间")
    current = serializers.BooleanField(help_text="是否为当前设备")


class LoginDeviceListDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """包装用户活跃登录设备列表的响应载荷序列化器。"""
    devices = LoginDeviceItemSerializer(many=True, help_text="当前用户活跃登录设备")


class CurrentUserUpdateDataSerializerOut(PassthroughRepresentationMixin, serializers.Serializer):
    """更新当前用户资料后返回的响应载荷序列化器。"""
    userName = serializers.CharField(allow_blank=True, allow_null=True, help_text="更新后的当前用户名")
    realName = serializers.CharField(allow_blank=True, allow_null=True, help_text="更新后的当前用户真实姓名")
    email = serializers.CharField(allow_blank=True, allow_null=True, help_text="更新后的当前用户邮箱")
    phone = serializers.CharField(allow_blank=True, allow_null=True, required=False, help_text="更新后的当前用户手机号")


class InitEmailDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """初始化邮箱验证元信息的响应载荷序列化器。"""
    interval = serializers.IntegerField(required=False, help_text="初始化邮箱验证码重发间隔秒数")


class InitOtpDataSerializer(PassthroughRepresentationMixin, serializers.Serializer):
    """包含初始化二次验证绑定详情的响应载荷序列化器。"""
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
