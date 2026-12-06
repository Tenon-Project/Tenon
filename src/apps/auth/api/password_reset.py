from django.http import HttpRequest, HttpResponse

from src.apps.auth.services.password_reset import (
    consume_password_reset_ip_quota,
    submit_password_reset_request,
    reset_password_with_code,
)
from src.apps.core.captcha.auth_hooks import (
    enforce_password_reset_captcha,
    get_required_captcha_challenge,
)
from src.util.Request import getClientIp
from src.util.response_serializers import api_success, api_fail, i18n_text

GENERIC_FORGOT_PASSWORD_MSG = "如果该账户存在且已绑定邮箱，重置请求已提交"


def forgot_password_submit(request: HttpRequest) -> HttpResponse:
    """POST /api/auth/password-reset/request — 提交忘记密码申请，永远返回通用成功消息"""
    req_data = request.validated_data
    real_name = req_data.get("realName", "")
    email = req_data.get("email", "")
    request_ip = getClientIp(request)

    captcha_response = enforce_password_reset_captcha(request)
    if captcha_response is not None:
        return captcha_response

    if not consume_password_reset_ip_quota(request_ip):
        return api_fail(
            message=i18n_text(
                "api.auth.passwordResetTooManyRequests",
                fallback="密码重置申请过于频繁，请稍后再试",
            ),
            code="PASSWORD_RESET_RATE_LIMITED",
            http_status=429,
        )

    submit_password_reset_request(real_name, email, request_ip=request_ip)

    return api_success(
        data=i18n_text("api.auth.forgotPasswordSubmitted", fallback=GENERIC_FORGOT_PASSWORD_MSG),
        message=i18n_text("api.auth.forgotPasswordSubmitted", fallback=GENERIC_FORGOT_PASSWORD_MSG),
    )


def captcha_challenge(request: HttpRequest) -> HttpResponse:
    """GET /api/auth/captcha/challenge — 获取匿名安全入口的人机验证 Challenge

    验证码当前不需要作答（整体关闭、或服务商判定无需作答）时返回
    ``requireCaptcha: false`` 的成功响应；只有服务商异常才返回错误，避免把
    「无需验证码」误报成服务不可用。
    """
    challenge = get_required_captcha_challenge(request)
    if challenge is None:
        return api_fail(
            message=i18n_text(
                "api.auth.captchaProviderError",
                fallback="验证码服务不可用，请联系管理员",
            ),
            code="CAPTCHA_PROVIDER_ERROR",
            http_status=503,
            requireCaptcha=True,
            captcha={},
        )
    if not challenge.get("requireCaptcha"):
        return api_success(data={"requireCaptcha": False})
    captcha = challenge.get("captcha") or {}
    if isinstance(captcha, dict) and captcha.get("provider_error"):
        return api_fail(
            message=i18n_text(
                "api.auth.captchaProviderError",
                fallback=captcha.get("msg") or "验证码服务不可用，请联系管理员",
            ),
            code="CAPTCHA_PROVIDER_ERROR",
            http_status=500,
            requireCaptcha=True,
            captcha=captcha,
        )
    return api_success(data=captcha)


def forgot_password_reset(request: HttpRequest) -> HttpResponse:
    """POST /api/auth/forgot-password/reset — 用邮箱验证码重置密码"""
    req_data = request.validated_data
    username = req_data.get("username", "")
    code = req_data.get("code", "")
    new_password = req_data.get("new_password", "")

    result = reset_password_with_code(username, code, new_password)

    if result["success"]:
        return api_success(
            message=i18n_text("api.auth.passwordResetSuccess", fallback="密码重置成功"),
        )
    return api_success(
        status=0,
        message=i18n_text(
            result.get("code", "api.auth.passwordResetFailed"),
            fallback=result.get("msg", "重置失败"),
        ),
        code=result.get("code"),
    )
