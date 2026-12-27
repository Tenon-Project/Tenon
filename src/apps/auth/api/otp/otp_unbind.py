import time
from django.apps import apps
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse
from src.apps.auth.services.two_factor import unbind_two_factor
from src.apps.auth.utils.authCodeUtils import user_otp_is_binding, send_unbind_otp_email, check_unbind_otp_email_code
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.cache_keys import CACHE_KEY_UNBIND_OTP_EMAIL
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_OTP_CODE_INCORRECT, MSG_OTP_COOLDOWN, MSG_OTP_EMAIL_FAILED, MSG_OTP_EMAIL_SENT, MSG_OTP_NOT_BOUND, MSG_OTP_UNBIND_SUCCESS
from src.util.requestUtils import get_user_id_from_request
from src.util.logger import Log

# 模块级获取 get_config 方法引用（非实际调用），config() 在函数内惰性调用。
config = apps.get_app_config('setting').get_config


def send_email_code(request: HttpRequest) -> HttpResponse:
    """解绑场景：发送邮箱验证码。

    Args:
        request: 已认证的传入 HTTP 请求对象。

    Returns:
        成功时返回验证码长度；未绑定、冷却中或发送失败时返回错误响应。
    """
    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid)
    if not user_otp_is_binding(user):
        return api_fail(message=i18n_text(MSG_OTP_NOT_BOUND, fallback="您未绑定OTP令牌!"))
    if cache.get(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{user.id}") and cache.get(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{user.id}").get('end_time') > time.time():
        seconds = int(cache.get(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{user.id}").get("end_time") - time.time())
        return api_fail(
            message=i18n_text(MSG_OTP_COOLDOWN, fallback=f"冷却中! 请等待{seconds}秒", seconds=seconds),
        )
    if send_unbind_otp_email(user):
        return api_success(
            data={
                'code_len': config().security.auth_code_length,
            },
            message=i18n_text(MSG_OTP_EMAIL_SENT, fallback="发件成功，请检查收件箱"),
        )
    return api_error(message=i18n_text(MSG_OTP_EMAIL_FAILED, fallback="发件失败"))


def unbind_otp(request: HttpRequest) -> HttpResponse:
    """校验解绑邮箱验证码并移除用户的 TOTP 绑定。

    Args:
        request: 携带已校验 ``code`` 的已认证 HTTP 请求对象。

    Returns:
        解绑成功返回成功响应；未绑定、验证码无效或解绑失败时返回失败响应。
    """
    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid)
    if not user_otp_is_binding(user):
        return api_fail(message=i18n_text(MSG_OTP_NOT_BOUND, fallback="您未绑定OTP令牌!"))
    req_json = request.validated_data
    code: str = req_json['code']
    if not code or not check_unbind_otp_email_code(user, code):
        return api_fail(message=i18n_text(MSG_OTP_CODE_INCORRECT, fallback="验证码不正确"))
    result = unbind_two_factor(user, request=request, method='totp')
    if not result.get('success'):
        return api_fail(message=result.get('msg') or i18n_text(MSG_OTP_CODE_INCORRECT, fallback="验证码不正确"))
    return api_success(
        data={'status': 1},
        message=i18n_text(MSG_OTP_UNBIND_SUCCESS, fallback="已解绑二次验证方式"),
    )
