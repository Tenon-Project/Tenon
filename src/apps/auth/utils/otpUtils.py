from django.http import HttpRequest

from src.apps.auth.services.two_factor import (
    user_has_two_factor,
    verify_two_factor,
    verify_two_factor_for_request,
)
from src.apps.user_manager.models import User


def has_two_factor_bound(user: User) -> bool:
    """判断用户是否已绑定任一二次验证方式。

    Args:
        user: 目标用户实例。

    Returns:
        至少绑定一种方式时返回 ``True``，否则返回 ``False``。
    """
    return user_has_two_factor(user)


def verify_2fa(
    user: User, code: str, request: HttpRequest = None, purpose: str = "operation",
    *, strict: bool = False,
) -> bool:
    """验证用户输入的二次验证凭证。

    Args:
        user: 待验证的用户实例。
        code: 动态验证码或一次性恢复码。
        request: 可选的原始 HTTP 请求（供适配器做风控）。
        purpose: 验证用途（如 ``"operation"``、``"unbind"``）。
        strict: fail-closed 标志；为 ``True`` 时未绑定任何二次验证方式一律判失败。

    Returns:
        验证通过返回 ``True``，否则返回 ``False``。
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

    Args:
        request: 标识当前用户的 HTTP 请求对象。
        code: 动态验证码或一次性恢复码。
        purpose: 验证用途。
        allow_trust_window: 是否允许命中信任窗即通过（供「会话内再次确认」类路径使用）。
        trust_seconds: 校验成功后登记的窗口时长；``None`` 沿用默认行为。
        strict: fail-closed 标志；为 ``True`` 时未绑定用户一律判失败。

    Returns:
        验证通过或命中允许的信任窗时返回 ``True``，否则返回 ``False``。
    """
    return verify_two_factor_for_request(
        request, code, purpose=purpose, allow_trust_window=allow_trust_window,
        trust_seconds=trust_seconds, strict=strict,
    )


def hasOTPBound(user: User) -> bool:
    """兼容旧调用名：判断用户是否已绑定任一二次验证方式。

    Args:
        user: 目标用户实例。

    Returns:
        至少绑定一种方式时返回 ``True``，否则返回 ``False``。
    """
    return has_two_factor_bound(user)


def getUserOTP_Token(user: User) -> str:
    """兼容旧调用名：主系统不再暴露适配器持有的 TOTP 密钥。

    Args:
        user: 目标用户实例。

    Raises:
        RuntimeError: 始终抛出，因为宿主不再暴露 TOTP 密钥。
    """
    raise RuntimeError("TOTP 密钥由 2FA 适配器插件持有，主系统不再暴露密钥")


def verify_otp(user: User, code: str) -> bool:
    """兼容旧调用名：验证用户的二次验证凭证。

    Args:
        user: 目标用户实例。
        code: 提交的验证码。

    Returns:
        验证通过返回 ``True``，否则返回 ``False``。
    """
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

    Args:
        request: 传入的 HTTP 请求对象。
        code: 提交的验证码。
        allow_trust_window: 是否允许命中信任窗即通过。
        trust_seconds: 校验成功后登记的窗口时长。
        strict: fail-closed 标志；未绑定二次验证方式一律判失败（API Key 创建/轮换、
            工具 grant 签发等提权路径必须传 ``True``）。

    Returns:
        验证通过返回 ``True``，否则返回 ``False``。
    """
    return verify_2fa_for_request(
        request, code, allow_trust_window=allow_trust_window,
        trust_seconds=trust_seconds, strict=strict,
    )
