from django.urls import path
from src.apps.user_manager import views

urlpatterns = [
    path('', views.UserListCreateAPIView.as_view(), name='user-list-create'),
    path('password-reset-requests', views.PasswordResetRequestListAPIView.as_view(), name='password-reset-requests'),
    path(
        'password-reset-requests/<uuid:request_id>/approve',
        views.PasswordResetRequestApproveAPIView.as_view(),
        name='password-reset-request-approve',
    ),
    path(
        'password-reset-requests/<uuid:request_id>/reject',
        views.PasswordResetRequestRejectAPIView.as_view(),
        name='password-reset-request-reject',
    ),
    path('<int:user_id>', views.UserDetailAPIView.as_view(), name='user-detail'),
    path('<int:user_id>/permission', views.UserPermissionAPIView.as_view(), name='user-permission'),
    path('<int:user_id>/reset-2fa', views.UserResetTwoFactorAPIView.as_view(), name='user-reset-two-factor'),
    path('me', views.CurrentUserAPIView.as_view(), name='user-me'),
    path('me/password', views.CurrentUserPasswordAPIView.as_view(), name='user-me-password'),
    path('me/login-devices', views.CurrentUserLoginDevicesAPIView.as_view(), name='user-login-devices'),
    path('me/login-devices/<uuid:session_id>', views.CurrentUserLoginDeviceDetailAPIView.as_view(), name='user-login-device-detail'),
    path('me/avatar/upload', views.CurrentUserAvatarUploadAPIView.as_view(), name='user-avatar-upload'),
    # 头像预签名直传：客户端获取预签名 URL 后直接上传，不经面板中转
    path('me/avatar/upload/presign', views.CurrentUserAvatarPresignAPIView.as_view(), name='user-avatar-presign'),
    path('me/avatar/upload/confirm', views.CurrentUserAvatarConfirmAPIView.as_view(), name='user-avatar-confirm'),
    path('me/avatar', views.CurrentUserAvatarAPIView.as_view(), name='user-avatar'),
    path('init/send-email', views.InitSendEmailAPIView.as_view(), name='init-send-email'),
    path('init/save', views.InitSaveAPIView.as_view(), name='init-save'),
    path('init/check-otp', views.InitCheckOtpAPIView.as_view(), name='init-check-otp'),
    # 删除用户前的级联影响预览
    path('<int:user_id>/cascade-preview', views.UserCascadePreviewAPIView.as_view(), name='user-cascade-preview'),
]
