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
    UserUpdateSerializer,
)
from src.apps.user_manager.api import initUser, password_reset_admin, userInfo, user_manager


class UserListCreateAPIView(SerializerAPIView):
    query_serializer_classes = {"get": UserListQuerySerializer}
    request_serializer_classes = {"post": UserCreateSerializer}
    response_serializer_classes = {"get": UserListResponseSerializer, "post": UserMessageResponseSerializer}

    @extend_schema(parameters=[UserListQuerySerializer], responses=UserListResponseSerializer)
    def get(self, request):
        return user_manager.getUserList(request)

    @extend_schema(request=UserCreateSerializer, responses=UserMessageResponseSerializer)
    def post(self, request):
        return user_manager.addUser(request)


class UserDetailAPIView(SerializerAPIView):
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
        return user_manager.getUserInfo(request, user_id=user_id)

    @extend_schema(request=UserUpdateSerializer, responses=UserDetailResponseSerializer)
    def put(self, request, user_id):
        return user_manager.setUserInfo(request, user_id=user_id)

    @extend_schema(request=UserDeleteSerializer, responses=UserMessageResponseSerializer)
    def delete(self, request, user_id):
        return user_manager.delUser(request, user_id=user_id)


class UserPermissionAPIView(SerializerAPIView):
    response_serializer_class = UserPermissionResponseSerializer

    @extend_schema(responses=UserPermissionResponseSerializer)
    def get(self, request, user_id):
        return user_manager.getUserPermission(request, user_id=user_id)


class UserResetTwoFactorAPIView(SerializerAPIView):
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request, user_id):
        return user_manager.resetUserTwoFactor(request, user_id=user_id)


class PasswordResetRequestListAPIView(SerializerAPIView):
    query_serializer_classes = {"get": PasswordResetRequestListQuerySerializer}
    response_serializer_class = PasswordResetRequestListResponseSerializer

    @extend_schema(parameters=[PasswordResetRequestListQuerySerializer], responses=PasswordResetRequestListResponseSerializer)
    def get(self, request):
        return password_reset_admin.listPasswordResetRequests(request)


class PasswordResetRequestApproveAPIView(SerializerAPIView):
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request, request_id):
        return password_reset_admin.approvePasswordResetRequest(request, request_id=request_id)


class PasswordResetRequestRejectAPIView(SerializerAPIView):
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request, request_id):
        return password_reset_admin.rejectPasswordResetRequest(request, request_id=request_id)


class CurrentUserAPIView(SerializerAPIView):
    request_serializer_classes = {"put": CurrentUserUpdateSerializer}
    response_serializer_classes = {
        "get": CurrentUserResponseSerializer,
        "put": CurrentUserUpdateResponseSerializer,
    }

    @extend_schema(responses=CurrentUserResponseSerializer)
    def get(self, request):
        return userInfo.getUserInfo(request)

    @extend_schema(request=CurrentUserUpdateSerializer, responses=CurrentUserUpdateResponseSerializer)
    def put(self, request):
        return userInfo.setUserInfo(request)


class CurrentUserPasswordAPIView(SerializerAPIView):
    request_serializer_classes = {"post": CurrentUserPasswordSerializer}
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=CurrentUserPasswordSerializer, responses=UserMessageResponseSerializer)
    def post(self, request):
        return userInfo.setPassword(request)


class CurrentUserLoginDevicesAPIView(SerializerAPIView):
    response_serializer_class = LoginDeviceListResponseSerializer

    @extend_schema(responses=LoginDeviceListResponseSerializer)
    def get(self, request):
        return userInfo.getLoginDevices(request)


class CurrentUserLoginDeviceDetailAPIView(SerializerAPIView):
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def delete(self, request, session_id):
        return userInfo.revokeLoginDevice(request, session_id)


class CurrentUserAvatarUploadAPIView(SerializerAPIView):
    request_serializer_classes = {"post": AvatarUploadSerializer}
    response_serializer_classes = {"post": UserMessageResponseSerializer}

    @extend_schema(request=AvatarUploadSerializer, responses=UserMessageResponseSerializer)
    def post(self, request):
        return userInfo.uploadAvatar(request)


class CurrentUserAvatarAPIView(View):
    @extend_schema(responses=OpenApiTypes.BINARY)
    def get(self, request):
        return userInfo.getAvatar(request)


class InitSendEmailAPIView(SerializerAPIView):
    query_serializer_classes = {"get": InitSendEmailQuerySerializer}
    response_serializer_class = InitEmailResponseSerializer

    @extend_schema(parameters=[InitSendEmailQuerySerializer], responses=InitEmailResponseSerializer)
    def get(self, request):
        return initUser.sendEmailVerifyCode(request)


class InitSaveAPIView(SerializerAPIView):
    request_serializer_classes = {"post": InitSaveSerializer}
    response_serializer_classes = {"post": InitOtpResponseSerializer}

    @extend_schema(request=InitSaveSerializer, responses=InitOtpResponseSerializer)
    def post(self, request):
        return initUser.initUserInfo(request)


class InitCheckOtpAPIView(SerializerAPIView):
    query_serializer_classes = {"get": InitCheckOtpQuerySerializer}
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(parameters=[InitCheckOtpQuerySerializer], responses=UserMessageResponseSerializer)
    def get(self, request):
        return initUser.checkOTP_Code(request)


class CurrentUserAvatarPresignAPIView(SerializerAPIView):
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request):
        return userInfo.presignAvatarUpload(request)


class CurrentUserAvatarConfirmAPIView(SerializerAPIView):
    response_serializer_class = UserMessageResponseSerializer

    @extend_schema(request=None, responses=UserMessageResponseSerializer)
    def post(self, request):
        return userInfo.confirmAvatarUpload(request)


class UserCascadePreviewAPIView(SerializerAPIView):
    response_serializer_class = UserDetailResponseSerializer

    @extend_schema(responses=UserDetailResponseSerializer)
    def get(self, request, user_id):
        return userInfo.getUserCascadePreview(request, user_id)
