"""OAuth2 管理器 URL 路由：登录方式、提供方、授权、回调与 2FA。"""

from django.urls import path

from src.apps.core.oauth2 import views


urlpatterns = [
    path("login-methods", views.OAuth2LoginMethodsAPIView.as_view(), name="oauth2-login-methods"),
    path("providers", views.OAuth2ProvidersAPIView.as_view(), name="oauth2-providers"),
    path("authorize", views.OAuth2AuthorizeAPIView.as_view(), name="oauth2-authorize"),
    path("callback", views.OAuth2CallbackAPIView.as_view(), name="oauth2-callback"),
    path("login-ticket/exchange", views.OAuth2LoginTicketExchangeAPIView.as_view(), name="oauth2-login-ticket-exchange"),
    path("two-factor/state", views.OAuth2TwoFactorStateAPIView.as_view(), name="oauth2-two-factor-state"),
    path("two-factor/verify", views.OAuth2TwoFactorVerifyAPIView.as_view(), name="oauth2-two-factor-verify"),
]
