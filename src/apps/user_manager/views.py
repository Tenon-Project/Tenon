from django.views import View
from drf_spectacular.utils import OpenApiTypes, extend_schema
from src.util.drf_views import SerializerAPIView

from src.apps.user_manager.serializers import (
    AvatarUploadSerializer,
    InitEmailResponseSerializer,
    InitOtpResponseSerializer,
    CurrentUserPasswordSerializer,
    CurrentUserResponseSerializer,
    CurrentUserUpdateResponseSerializer,
    CurrentUserUpdateSerializer,
    InitCheckOtpQuerySerializer,
    InitSaveSerializer,
    InitSendEmailQuerySerializer,
    LoginDeviceListResponseSerializer,
    PasswordResetRequestListQuerySerializer,
    PasswordResetRequestListResponseSerializer,
    UserCreateSerializer,
    UserDeleteSerializer,
    UserDetailResponseSerializer,
    UserListQuerySerializer,
    UserListResponseSerializer,
    UserMessageResponseSerializer,
    UserPermissionResponseSerializer,
    UserResetTwoFactorSerializer,
    UserUpdateSerializer,
)
from src.apps.user_manager.api import initUser, password_reset_admin, userInfo, user_manager


class UserListCreateAPIView(SerializerAPIView):
    """用户列表查询与新用户创建的 API 视图。"""
    query_serializer_classes = {"get": UserListQuerySerializer}
    request_serializer_classes = {"post": UserCreateSerializer}
    response_serializer_classes = {"get": UserListResponseSerializer, "post": UserMessageResponseSerializer}

    @extend_schema(parameters=[UserListQuerySerializer], responses=UserListResponseSerializer)
    def get(self, request):
        """返回分页筛选后的用户列表。

        Args:
            request: 携带已校验查询参数的 DRF 请求对象。

        Returns:
            包含分页用户列表的 HTTP 响应对象。
        """
        return user_manager.getUserList(request)

    @extend_schema(request=UserCreateSerializer, responses=UserMessageResponseSerializer)
    def post(self, request):
        """创建新用户账户。

        Args:
            request: 携带已校验创建载荷的 DRF 请求对象。

        Returns:
            表示创建结果的 HTTP 响应对象。
        """
        return user_manager.addUser(request)


class UserDetailAPIView(SerializerAPIView):
    """单个用户查询、更新与删除的 API 视图。"""
    request_serializer_classes = {
        "put": UserUpdateSerializer,
        "delete": UserDeleteSerializer,
    }
    response_serializer_classes = {
        "get": UserDetailResponseSerializer,
        "put": UserDetailResponseSerializer,
        "delete": UserMessageResponseSerializer,
    }

    @extend_schema(responses=UserDetailResponseSerializer)
    def get(self, request, user_id):
        """获取指定用户的详细信息。

        Args:
            request: 传入的 DRF 请求对象。
            user_id: 目标用户主键 ID。

        Returns:
            包含用户详情或错误信息的 HTTP 响应对象。
        """
        return user_manager.getUserInfo(request, user_id=user_id)

    @extend_schema(request=UserUpdateSerializer, responses=UserDetailResponseSerializer)
    def put(self, request, user_id):
        """更新指定用户的属性、密码、权限组或启用状态。

        Args:
            request: 携带已校验更新载荷的 DRF 请求对象。
            user_id: 目标用户主键 ID。

        Returns:
            包含更新后用户详情或错误信息的 HTTP 响应对象。
        """
        return user_manager.setUserInfo(request, user_id=user_id)

    @extend_schema(request=UserDeleteSerializer, responses=UserMessageResponseSerializer)
    def delete(self, request, user_id):
        """删除指定用户账户。

        Args:
            request: 携带可选二次验证码的 DRF 请求对象。
            user_id: 目标用户主键 ID。

        Returns:
            表示删除结果的 HTTP 响应对象。
        """
        return user_manager.delUser(request, user_id=user_id)


class UserPermissionAPIView(SerializerAPIView):
    """获取用户生效权限组的 API 视图。"""
    response_serializer_class = UserPermissionResponseSerializer

    @extend_schema(responses=UserPermissionResponseSerializer)
    def get(self, request, user_id):
        """获取指定用户所属的权限组列表。

        Args:
            request: 传入的 DRF 请求对象。
            user_id: 目标用户主键 ID。

        Returns:
            包含用户权限组与 ID 列表的 HTTP 响应对象。
        """
        return user_manager.getUserPermission(request, user_id=user_id)


class UserResetTwoFactorAPIView(SerializerAPIView):
    """重置用户已绑定二次验证方式的 API 视图。"""
    request_serializer_classes = {"post": UserResetTwoFactorSerializer}
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=UserResetTwoFactorSerializer, responses=UserMessageResponseSerializer)
    def post(self, request, user_id):
        """解绑目标用户的全部二次验证方式。

        Args:
            request: 携带操作者二次验证数据的 DRF 请求对象。
            user_id: 目标用户主键 ID。

        Returns:
            表示重置结果的 HTTP 响应对象。
        """
        return user_manager.resetUserTwoFactor(request, user_id=user_id)


class PasswordResetRequestListAPIView(SerializerAPIView):
    """查询待审批密码重置请求列表的 API 视图。"""
    query_serializer_classes = {"get": PasswordResetRequestListQuerySerializer}
    response_serializer_class = PasswordResetRequestListResponseSerializer

    @extend_schema(parameters=[PasswordResetRequestListQuerySerializer], responses=PasswordResetRequestListResponseSerializer)
    def get(self, request):
        """返回分页后的待审批密码重置请求列表。

        Args:
            request: 携带分页参数的 DRF 请求对象。

        Returns:
            包含待审批密码重置请求的 HTTP 响应对象。
        """
        return password_reset_admin.listPasswordResetRequests(request)


class PasswordResetRequestApproveAPIView(SerializerAPIView):
    """审批通过密码重置请求的 API 视图。"""
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request, request_id):
        """审批通过指定的密码重置请求。

        Args:
            request: 管理员发起的 DRF 请求对象。
            request_id: 密码重置请求 UUID。

        Returns:
            表示审批结果的 HTTP 响应对象。
        """
        return password_reset_admin.approvePasswordResetRequest(request, request_id=request_id)


class PasswordResetRequestRejectAPIView(SerializerAPIView):
    """拒绝密码重置请求的 API 视图。"""
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request, request_id):
        """拒绝指定的密码重置请求。

        Args:
            request: 管理员发起的 DRF 请求对象。
            request_id: 密码重置请求 UUID。

        Returns:
            表示拒绝结果的 HTTP 响应对象。
        """
        return password_reset_admin.rejectPasswordResetRequest(request, request_id=request_id)


class CurrentUserAPIView(SerializerAPIView):
    """读取与更新当前已认证用户资料的 API 视图。"""
    request_serializer_classes = {"put": CurrentUserUpdateSerializer}
    response_serializer_classes = {
        "get": CurrentUserResponseSerializer,
        "put": CurrentUserUpdateResponseSerializer,
    }

    @extend_schema(responses=CurrentUserResponseSerializer)
    def get(self, request):
        """返回当前已认证用户的资料与权限快照。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            包含当前用户详情的 HTTP 响应对象。
        """
        return userInfo.getUserInfo(request)

    @extend_schema(request=CurrentUserUpdateSerializer, responses=CurrentUserUpdateResponseSerializer)
    def put(self, request):
        """更新当前已认证用户的可修改资料字段。

        Args:
            request: 携带资料更新数据的 DRF 请求对象。

        Returns:
            包含更新后资料字段的 HTTP 响应对象。
        """
        return userInfo.setUserInfo(request)


class CurrentUserPasswordAPIView(SerializerAPIView):
    """当前已认证用户自助修改密码的 API 视图。"""
    request_serializer_classes = {"post": CurrentUserPasswordSerializer}
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=CurrentUserPasswordSerializer, responses=UserMessageResponseSerializer)
    def post(self, request):
        """在校验通过后修改当前用户密码。

        Args:
            request: 携带新旧密码及可选二次验证码的 DRF 请求对象。

        Returns:
            表示密码修改结果的 HTTP 响应对象。
        """
        return userInfo.setPassword(request)


class CurrentUserLoginDevicesAPIView(SerializerAPIView):
    """查询当前已认证用户活跃登录设备的 API 视图。"""
    response_serializer_class = LoginDeviceListResponseSerializer

    @extend_schema(responses=LoginDeviceListResponseSerializer)
    def get(self, request):
        """返回当前用户的活跃登录设备会话列表。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            包含活跃登录设备的 HTTP 响应对象。
        """
        return userInfo.getLoginDevices(request)


class CurrentUserLoginDeviceDetailAPIView(SerializerAPIView):
    """吊销指定登录设备会话的 API 视图。"""
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def delete(self, request, session_id):
        """吊销指定的非当前登录设备会话。

        Args:
            request: 传入的 DRF 请求对象。
            session_id: 待吊销登录设备会话的 UUID。

        Returns:
            表示吊销结果的 HTTP 响应对象。
        """
        return userInfo.revokeLoginDevice(request, session_id)


class CurrentUserAvatarUploadAPIView(SerializerAPIView):
    """以 Base64 形式上传当前用户头像的 API 视图。"""
    request_serializer_classes = {"post": AvatarUploadSerializer}
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=AvatarUploadSerializer, responses=UserMessageResponseSerializer)
    def post(self, request):
        """上传并保存当前用户的新头像图片。

        Args:
            request: 携带 Base64 图片数据与 SHA-256 哈希的 DRF 请求对象。

        Returns:
            表示上传结果的 HTTP 响应对象。
        """
        return userInfo.uploadAvatar(request)


class CurrentUserAvatarAPIView(View):
    """返回当前用户头像文件的 Django 视图。"""
    @extend_schema(responses=OpenApiTypes.BINARY)
    def get(self, request):
        """返回当前用户头像文件或默认头像图片。

        Args:
            request: 传入的 HTTP 请求对象。

        Returns:
            包含头像图片字节流的文件响应对象。
        """
        return userInfo.getAvatar(request)


class InitSendEmailAPIView(SerializerAPIView):
    """新用户初始化期间发送邮箱验证码的 API 视图。"""
    query_serializer_classes = {"get": InitSendEmailQuerySerializer}
    response_serializer_class = InitEmailResponseSerializer

    @extend_schema(parameters=[InitSendEmailQuerySerializer], responses=InitEmailResponseSerializer)
    def get(self, request):
        """向新用户发送邮箱验证码。

        Args:
            request: 携带目标邮箱参数的 DRF 请求对象。

        Returns:
            包含发送状态与重发间隔的 HTTP 响应对象。
        """
        return initUser.sendEmailVerifyCode(request)


class InitSaveAPIView(SerializerAPIView):
    """保存新用户初始化资料与凭据的 API 视图。"""
    request_serializer_classes = {"post": InitSaveSerializer}
    response_serializer_classes = {"post": InitOtpResponseSerializer}

    @extend_schema(request=InitSaveSerializer, responses=InitOtpResponseSerializer)
    def post(self, request):
        """提交新用户初始化信息，并按配置发起二次验证绑定。

        Args:
            request: 携带初始化字段的 DRF 请求对象。

        Returns:
            表示完成状态或返回二次验证绑定详情的 HTTP 响应对象。
        """
        return initUser.initUserInfo(request)


class InitCheckOtpAPIView(SerializerAPIView):
    """确认新用户初始化期间二次验证绑定的 API 视图。"""
    query_serializer_classes = {"get": InitCheckOtpQuerySerializer}
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(parameters=[InitCheckOtpQuerySerializer], responses=UserMessageResponseSerializer)
    def get(self, request):
        """校验提交的 OTP 验证码以完成新用户初始化。

        Args:
            request: 携带 ``code`` 查询参数的 DRF 请求对象。

        Returns:
            表示绑定成功或失败的 HTTP 响应对象。
        """
        return initUser.checkOTP_Code(request)


class CurrentUserAvatarPresignAPIView(SerializerAPIView):
    """签发当前用户头像预签名上传 URL 的 API 视图。"""
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request):
        """生成用于头像直传的预签名 PUT URL。

        Args:
            request: 携带可选 ``content_type`` 的 DRF 请求对象。

        Returns:
            包含预签名 URL 与对象键的 HTTP 响应对象。
        """
        return userInfo.presignAvatarUpload(request)


class CurrentUserAvatarConfirmAPIView(SerializerAPIView):
    """确认头像预签名上传完成的 API 视图。"""
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request):
        """确认已上传的头像对象键并绑定到当前用户。

        Args:
            request: 携带 ``object_key`` 的 DRF 请求对象。

        Returns:
            表示确认结果的 HTTP 响应对象。
        """
        return userInfo.confirmAvatarUpload(request)


class UserCascadePreviewAPIView(SerializerAPIView):
    """预览禁用或删除用户时受影响记录数的 API 视图。"""
    response_serializer_class = UserDetailResponseSerializer

    @extend_schema(responses=UserDetailResponseSerializer)
    def get(self, request, user_id):
        """返回与目标用户关联的资源及记录数量。

        Args:
            request: 传入的 DRF 请求对象。
            user_id: 目标用户主键 ID。

        Returns:
            包含级联影响统计数据的 HTTP 响应对象。
        """
        return userInfo.getUserCascadePreview(request, user_id)
