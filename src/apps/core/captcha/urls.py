from django.urls import path

from src.apps.core.captcha import views


urlpatterns = [
    path("state", views.CaptchaStateAPIView.as_view(), name="captcha-state"),
    path("challenge", views.CaptchaChallengeAPIView.as_view(), name="captcha-challenge"),
    path("providers", views.CaptchaProvidersAPIView.as_view(), name="captcha-providers"),
    path("verify", views.CaptchaVerifyAPIView.as_view(), name="captcha-verify"),
]
