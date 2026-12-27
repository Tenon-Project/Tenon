"""初始化新用户账户。"""
import time
from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.http import HttpRequest, HttpResponse
from src.apps.auth.services.two_factor import confirm_two_factor_bind, start_two_factor_bind
from src.apps.auth.utils.authCodeUtils import generate_verification_code
from src.apps.message.api.message import send_email
from src.apps.message.models import MessageBody
from src.apps.user_manager.api._current_user import resolve_current_user
from src.util.cache_keys import CACHE_KEY_INIT_EMAIL_VERIFY
from src.util.passwordUtils import verifyPasswordRules, encrypt_password
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_ILLEGAL_ACCESS, MSG_OTP_BIND_FAILED, MSG_OTP_BIND_STATE_INVALID, MSG_OTP_BIND_SUCCESS, MSG_OTP_CODE_INCORRECT, MSG_OTP_COOLDOWN, MSG_PARAMS_INCOMPLETE, MSG_USER_EMAIL_VERIFY_MISMATCH, MSG_USER_EMAIL_VERIFY_SENT, MSG_USER_INITIALIZED, MSG_USER_INIT_OTP_REQUIRED, MSG_USER_NOT_NEW_USER, MSG_USER_PASSWORD_INVALID, MSG_USER_USERNAME_INVALID
from src.util.logger import Log
config = apps.get_app_config('setting').get_config


def _email_configured() -> bool:
    """检查系统是否已配置邮件发送服务。

    Returns:
        系统设置中已配置邮件主机时返回 True，否则返回 False。
    """
    try:
        return bool(config().message.email_host)
    except Exception:
        return False


def sendEmailVerifyCode(request: HttpRequest) -> HttpResponse:
    """发送新用户账户初始化所需的邮箱验证码。

    Args:
        request: 包含目标 ``email`` 查询参数的 HTTP 请求对象。

    Returns:
        包含发送状态及重发冷却间隔的 HTTP 响应对象。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    if not user.isNewUser:
        return api_error(message=i18n_text(MSG_USER_NOT_NEW_USER, fallback="您不是新用户，请通过正常渠道修改用户信息"))
    if not _email_configured():
        return api_fail(message=i18n_text("api.user.emailNotConfigured", fallback="邮件服务未配置，无法发送验证码"))
    email = request.query_params.get('email', None)
    if not email:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    user_cache = cache.get(f"{CACHE_KEY_INIT_EMAIL_VERIFY}_{user.id}", None)
    if user_cache and user_cache.get('end_time') and user_cache.get('end_time') > time.time():
        seconds = int(user_cache.get("end_time") - time.time())
        return api_fail(message=i18n_text(MSG_OTP_COOLDOWN, fallback=f'冷却中! 请等待{seconds}秒', seconds=seconds))
    code = generate_verification_code(config().security.auth_code_length)
    title = f"需验证您的操作"
    content = f"【操作验证】验证码：{code}（{config().security.auth_code_timeout}分钟内有效）。您正在初始化账户并绑定二次验证方式，请勿将验证码告诉他人。\n（系统消息请勿回复）"
    send_result = send_email(MessageBody(
        title=title,
        content=content,
        recipient=user,
        email_sms_only=True
    ))
    if not send_result:
        return api_fail(message=i18n_text("api.user.emailSendFailed", fallback="邮件发送失败，请检查邮件服务配置"))
    currentTime = time.time()
    cache.set(f"{CACHE_KEY_INIT_EMAIL_VERIFY}_{user.id}", {
        "code": code,
        'email': email,
        'start_time': currentTime,
        'end_time': currentTime + config().security.auth_code_resend_interval,
    }, config().security.auth_code_timeout * 60)
    return api_success(data={
        'interval': config().security.auth_code_resend_interval,
    }, message=i18n_text(MSG_USER_EMAIL_VERIFY_SENT, fallback="发件成功，请检查收件箱"))


def initUserInfo(request: HttpRequest) -> HttpResponse:
    """完成新用户的初始资料与密码设置。

    Args:
        request: 包含已校验初始化字段的 HTTP 请求对象。

    Returns:
        表示初始化成功或提示绑定强制二次验证的 HTTP 响应对象。
    """
    req_json = request.validated_data
    user, error = resolve_current_user(request)
    if error:
        return error
    if not user.isNewUser:
        return api_error(message=i18n_text(MSG_USER_NOT_NEW_USER, fallback="您不是新用户，请通过正常渠道修改用户信息"))
    email = req_json.get('email', '')
    password = req_json.get('password', '')
    verify_code = req_json.get('verify_code', '')
    user_name = req_json.get('user_name', '')
    email_ok = _email_configured()
    if not email or not password or not user_name:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if email_ok:
        if not verify_code:
            return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
        user_cache = cache.get(f"{CACHE_KEY_INIT_EMAIL_VERIFY}_{user.id}", None)
        if not user_cache or user_cache.get("code") != verify_code:
            return api_fail(message=i18n_text(MSG_OTP_CODE_INCORRECT, fallback="验证码错误"))
        if user_cache.get('email') != email:
            return api_fail(message=i18n_text(MSG_USER_EMAIL_VERIFY_MISMATCH, fallback="要绑定的邮箱与接收验证码的邮箱不一致"))
    if user_name and (len(user_name) < 3 or len(user_name) > 20):
        return api_fail(message=i18n_text(MSG_USER_USERNAME_INVALID, fallback="用户名格式错误(3-20字符)"))
    user.userName = user_name
    user.email = email
    pv, pv_msg = verifyPasswordRules(password, config().security.password_level)
    if not pv:
        return api_fail(message=i18n_text(MSG_USER_PASSWORD_INVALID, fallback="新密码格式不合规", detail=pv_msg))
    user.password, user.passwordSalt = encrypt_password(password)
    should_bind_2fa = bool(config().security.force_otp_bind)
    with transaction.atomic():
        user.save()
        if not should_bind_2fa:
            user.isNewUser = False
            user.save()
    if should_bind_2fa:
        result = start_two_factor_bind(user, request=request, method='totp', purpose='new_user_bind')
        if not result.get('success'):
            return api_fail(message=i18n_text(MSG_OTP_BIND_STATE_INVALID, fallback=result.get('msg') or "绑定错误，请尝试重新绑定"))
        return api_success(data={
            'qrcode': result.get('qrcode', ''),
            'method': result.get('method', 'totp'),
            'secret': result.get('secret', ''),
        }, message=i18n_text(MSG_USER_INIT_OTP_REQUIRED, fallback="请绑定二次验证方式"))
    return api_success(message=i18n_text(MSG_USER_INITIALIZED, fallback="初始化成功"))


def checkOTP_Code(request: HttpRequest) -> HttpResponse:
    """校验 OTP 验证码以完成新用户的强制二次验证绑定。

    Args:
        request: 包含 ``code`` 查询参数的 HTTP 请求对象。

    Returns:
        表示二次验证绑定是否成功的 HTTP 响应对象。
    """
    if not config().security.force_otp_bind:
        return api_error(message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问"))
    code = request.query_params.get('code', None)
    user, error = resolve_current_user(request)
    if error:
        return error
    if not user.isNewUser:
        return api_error(message=i18n_text(MSG_USER_NOT_NEW_USER, fallback="您不是新用户，请通过正常渠道修改用户信息"))
    result = confirm_two_factor_bind(user, code, request=request, method='totp', purpose='new_user_bind')
    if result.get('success'):
        user.isNewUser = False
        user.save()
        return api_success(message=i18n_text(MSG_OTP_BIND_SUCCESS, fallback="绑定成功"))
    if result.get('code') == '2FA_BIND_STATE_INVALID':
        return api_fail(message=i18n_text(MSG_OTP_BIND_STATE_INVALID, fallback=result.get('msg') or "绑定错误，请尝试重新绑定"))
    return api_fail(message=i18n_text(MSG_OTP_BIND_FAILED, fallback=result.get('msg') or "绑定失败，请检查验证码"))
