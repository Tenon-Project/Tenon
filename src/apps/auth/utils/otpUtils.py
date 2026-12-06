from django.http import HttpRequest

from src.apps.auth.services.two_factor import (
    user_has_two_factor,
    verify_two_factor,
    verify_two_factor_for_request,
)
from src.apps.user_manager.models import User


def has_two_factor_bound(user: User) -> bool:
    """用户是否已绑定任一二次验证方式。"""
    return user_has_two_factor(user)


def verify_2fa(
    user: User, code: str, request: HttpRequest = None, purpose: str = "operation",
    *, strict: bool = False,
) -> bool:
    """验证用户输入的二次验证凭证。

    Parameters
    ----------
    user:
        待验证用户。
    code:
        验证码。
    request:
        原始请求（供适配器做风控）。
    purpose:
        用途（operation / unbind / ...）。
    strict:
        fail-closed：未绑定二次验证方式一律判失败。

    Returns
    -------
    bool
        是否通过。
    """
    return verify_two_factor(user, code, request=request, purpose=purpose, strict=strict)


def verify_2fa_for_request(
    request: HttpRequest,
    code,
    purpose: str = "operation",
    *,
    allow_trust_window: bool = False,
    trust_seconds: object = None,
    strict: bool = False,
) -> bool:
    """通过请求上下文验证当前用户的二次验证凭证。

    Parameters
    ----------
    request:
        原始请求。
    code:
        验证码。
    purpose:
        用途。
    allow_trust_window:
        是否允许命中信任窗即通过（"会话内再次确认"类路径使用）。
    trust_seconds:
        校验成功后登记的窗口时长；None 用默认窗口。
    strict:
        fail-closed：未绑定二次验证方式一律判失败。

    Returns
    -------
    bool
        是否通过。
    """
    return verify_two_factor_for_request(
        request, code, purpose=purpose, allow_trust_window=allow_trust_window,
        trust_seconds=trust_seconds, strict=strict,
    )


def hasOTPBound(user: User) -> bool:
    """兼容旧调用名：用户是否已绑定任一二次验证方式。"""
    return has_two_factor_bound(user)


def getUserOTP_Token(user: User) -> str:
    """兼容旧调用名：主系统不再暴露 TOTP 密钥。"""
    raise RuntimeError("TOTP 密钥由 2FA 适配器插件持有，主系统不再暴露密钥")


def verify_otp(user: User, code: str) -> bool:
    """兼容旧调用名：验证二次验证凭证。"""
    return verify_2fa(user, code)


def verify_otp_for_request(
    request: HttpRequest,
    code,
    *,
    allow_trust_window: bool = False,
    trust_seconds: object = None,
    strict: bool = False,
) -> bool:
    """兼容旧调用名：验证当前请求用户的二次验证凭证。

    Parameters
    ----------
    request:
        原始请求。
    code:
        验证码。
    allow_trust_window:
        是否允许命中信任窗即通过。
    trust_seconds:
        校验成功后登记的窗口时长。
    strict:
        fail-closed：未绑定二次验证方式一律判失败（API Key 创建/轮换、
        工具 grant 签发等提权路径必须传 True）。

    Returns
    -------
    bool
        是否通过。
    """
    return verify_2fa_for_request(
        request, code, allow_trust_window=allow_trust_window,
        trust_seconds=trust_seconds, strict=strict,
    )
