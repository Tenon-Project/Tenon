import time
from django.apps import apps
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse
from src.apps.auth.services.two_factor import confirm_two_factor_bind, start_two_factor_bind
from src.apps.auth.utils.authCodeUtils import user_otp_is_binding, check_bind_otp_email_code, send_bind_otp_email
from src.apps.user_manager.util.userUtils import get_user_by_id
from src.util.cache_keys import CACHE_KEY_BIND_OTP_EMAIL
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_OTP_ALREADY_BOUND, MSG_OTP_BIND_FAILED, MSG_OTP_BIND_STATE_INVALID, MSG_OTP_BIND_SUCCESS, MSG_OTP_CODE_INCORRECT, MSG_OTP_COOLDOWN, MSG_OTP_EMAIL_FAILED, MSG_OTP_EMAIL_SENT, MSG_PARAMS_INCOMPLETE
from src.util.requestUtils import get_user_id_from_request

# 模块级获取 get_config 方法引用（非实际调用），config() 在函数内惰性调用。
config = apps.get_app_config('setting').get_config


def _config_value(value):
    """解包配置项对象以获取其底层值。

    Args:
        value: 暴露 ``unwrap()`` 方法的配置项包装对象。

    Returns:
        解包后的配置值。
    """
    return value.unwrap()


def send_email_code(request: HttpRequest) -> HttpResponse:
    """绑定场景：发送邮箱验证码。

    Args:
        request: 已认证的传入 HTTP 请求对象。

    Returns:
        成功时返回验证码长度与重发间隔；已绑定、冷却中或发送失败时返回错误响应。
    """
    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid)
    if user_otp_is_binding(user):
        return api_fail(message=i18n_text(MSG_OTP_ALREADY_BOUND, fallback="您已绑定过OTP令牌!"))
    if (
        cache.get(f"{CACHE_KEY_BIND_OTP_EMAIL}_{user.id}") and
        cache.get(f"{CACHE_KEY_BIND_OTP_EMAIL}_{user.id}").get('end_time') > time.time()):
        seconds = int(cache.get(f"{CACHE_KEY_BIND_OTP_EMAIL}_{user.id}")["end_time"] - time.time())
        return api_fail(
            message=i18n_text(MSG_OTP_COOLDOWN, fallback=f"冷却中! 请等待{seconds}秒", seconds=seconds),
        )
    if send_bind_otp_email(user):
        return api_success(
            data={
                'code_len': config().security.auth_code_length,
                'interval': config().security.auth_code_resend_interval,
            },
            message=i18n_text(MSG_OTP_EMAIL_SENT, fallback="发件成功，请检查收件箱"),
        )
    return api_error(message=i18n_text(MSG_OTP_EMAIL_FAILED, fallback="发件失败"))


def check_email_code(request: HttpRequest) -> HttpResponse:
    """绑定场景：校验邮箱验证码并获取二次验证绑定材料。

    Args:
        request: 携带已校验 ``code`` 的已认证 HTTP 请求对象。

    Returns:
        成功时返回二维码、方式与密钥；已绑定、验证码无效或启动失败时返回失败响应。
    """
    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid)
    req_json = request.validated_data
    if user_otp_is_binding(user):
        return api_fail(message=i18n_text(MSG_OTP_ALREADY_BOUND, fallback="您已绑定过OTP!"))
    auth_code = req_json['code']
    if not auth_code or not check_bind_otp_email_code(user, auth_code):
        return api_fail(message=i18n_text(MSG_OTP_CODE_INCORRECT, fallback="验证码不正确"))
    result = start_two_factor_bind(user, request=request, method='totp')
    if not result.get('success'):
        return api_fail(message=i18n_text(MSG_OTP_BIND_STATE_INVALID, fallback=result.get('msg') or "绑定错误，请尝试重新绑定"))
    return api_success(data={
        'qrcode': result.get('qrcode', ''),
        'method': result.get('method', 'totp'),
        'secret': result.get('secret', ''),
    })


def bind_otp_check(request: HttpRequest) -> HttpResponse:
    """绑定场景：校验二次验证凭证以确认绑定。

    Args:
        request: 携带已校验 ``code`` 的已认证 HTTP 请求对象。

    Returns:
        绑定成功返回成功响应；状态异常、参数缺失或校验失败返回错误响应。
    """
    req_json = request.validated_data
    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid)
    otp_code = req_json['code']
    if user_otp_is_binding(user):
        return api_fail(message=i18n_text(MSG_OTP_ALREADY_BOUND, fallback="您已绑定过OTP!"))
    if not otp_code:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    result = confirm_two_factor_bind(user, otp_code, request=request, method='totp')
    if result.get('success'):
        return api_success(message=i18n_text(MSG_OTP_BIND_SUCCESS, fallback="绑定成功"))
    if result.get('code') == '2FA_BIND_STATE_INVALID':
        return api_fail(message=i18n_text(MSG_OTP_BIND_STATE_INVALID, fallback=result.get('msg') or "绑定错误，请尝试重新绑定"))
    return api_fail(message=i18n_text(MSG_OTP_BIND_FAILED, fallback=result.get('msg') or "绑定失败，请检查令牌"))
