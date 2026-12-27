"""验证码模块 URL 路由：状态、challenge、服务商列表与校验端点。"""
from django.urls import path

from src.apps.core.captcha import views


urlpatterns = [
    path("state", views.CaptchaStateAPIView.as_view(), name="captcha-state"),
    path("challenge", views.CaptchaChallengeAPIView.as_view(), name="captcha-challenge"),
    path("providers", views.CaptchaProvidersAPIView.as_view(), name="captcha-providers"),
    path("verify", views.CaptchaVerifyAPIView.as_view(), name="captcha-verify"),
]
