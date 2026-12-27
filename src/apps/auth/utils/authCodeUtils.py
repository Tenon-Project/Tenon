import secrets
import time

from django.apps import apps
from django.core.cache import cache

from src.apps.auth.services.two_factor import user_has_two_factor
from src.apps.message.models import MessageBody
from src.apps.message.api.message import send_email
from src.apps.user_manager.models import User

from src.util.cache_keys import CACHE_KEY_BIND_OTP_EMAIL, CACHE_KEY_UNBIND_OTP_EMAIL

# 模块级获取 get_config 方法引用（非实际调用）。
# Django 在导入视图/工具模块时已完成 app 注册，get_app_config 可安全调用。
# config() 在函数内部调用时才真正加载配置，实现惰性读取。
config = apps.get_app_config('setting').get_config


def user_otp_is_binding(user: User):
    """判断用户是否已绑定任一二次验证方式。

    Args:
        user: 目标用户实例。

    Returns:
        已绑定二次验证时返回 ``True``，否则返回 ``False``。
    """
    return user_has_two_factor(user)


def generate_verification_code(length=8):
    """生成密码学安全的纯数字随机验证码。

    Args:
        length: 期望生成的十进制数字位数。

    Returns:
        指定长度的数字验证码字符串。
    """
    digits = "0123456789"
    verification_code = "".join(secrets.choice(digits) for _ in range(length))
    return verification_code


def send_bind_otp_email(user: User):
    """发送绑定 OTP 令牌的验证邮件。

    Args:
        user: 接收邮件的目标用户实例。

    Returns:
        发送成功时返回邮件发送结果（真值），失败时返回 ``False``。
    """
    code = generate_verification_code(config().security.auth_code_length)
    currentTime = time.time()
    title = f"需验证您的操作"
    content = f"【操作验证】验证码：{code}（{config().security.auth_code_timeout}分钟内有效）。您正在绑定二次验证方式，请勿将验证码告诉他人。\n（系统消息请勿回复）"
    send_res = send_email(MessageBody(
        title=title,
        content=content,
        recipient=user,
        email_sms_only=True
    ))
    if send_res:
        cache.set(f"{CACHE_KEY_BIND_OTP_EMAIL}_{user.id}", {
            "code": code,
            'start_time': currentTime,
            'end_time': currentTime + config().security.auth_code_resend_interval,
        }, config().security.auth_code_timeout * 60)
        return send_res
    return False


def send_unbind_otp_email(user: User):
    """发送解绑 OTP 令牌的验证邮件。

    Args:
        user: 接收邮件的目标用户实例。

    Returns:
        发送成功时返回邮件发送结果（真值），失败时返回 ``False``。
    """
    code = generate_verification_code(config().security.auth_code_length)
    currentTime = time.time()
    title = f"需验证您的操作"
    content = f"【操作验证】验证码：{code}（{config().security.auth_code_timeout}分钟内有效）。您正在解除绑定二次验证方式，请勿将验证码告诉他人。\n（系统消息请勿回复）"
    send_res = send_email(MessageBody(
        title=title,
        content=content,
        recipient=user,
        email_sms_only=True
    ))
    if send_res:
        cache.set(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{user.id}", {
            "code": code,
            'start_time': currentTime,
            'end_time': currentTime + config().security.auth_code_resend_interval,
        }, config().security.auth_code_timeout * 60)
        return send_res
    return False


def _check_code(code, cache_key):
    """将用户提交的验证码与缓存记录进行比对。

    Args:
        code: 用户提供的验证码。
        cache_key: 存放预期验证码载荷的缓存键。

    Returns:
        缓存存在且验证码匹配时返回 ``True``，否则返回 ``False``。
    """
    cache_code = cache.get(cache_key)
    if cache_code is None:
        return False
    if cache_code.get('code') != code:
        return False
    return True


def check_bind_otp_email_code(user: User, code):
    """校验绑定 OTP 令牌的邮箱验证码。

    Args:
        user: 正在绑定的用户实例。
        code: 提交的验证码。

    Returns:
        与缓存值匹配时返回 ``True``，否则返回 ``False``。
    """
    return _check_code(code, f"{CACHE_KEY_BIND_OTP_EMAIL}_{user.id}")


def check_unbind_otp_email_code(user: User, code):
    """校验解绑 OTP 令牌的邮箱验证码。

    Args:
        user: 正在解绑的用户实例。
        code: 提交的验证码。

    Returns:
        与缓存值匹配时返回 ``True``，否则返回 ``False``。
    """
    return _check_code(code, f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{user.id}")
