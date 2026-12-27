"""认证相关验证码 Hook：登录失败计数与阈值控制、登录/找回密码入口的验证码强制校验。"""
from __future__ import annotations

from typing import Any

from django.core.cache import cache

from src.apps.core.captcha.registry import captcha_registry
from src.util.Request import getClientIp
from src.util.cache_keys import CACHE_KEY_USER_TEMP_LIMIT
from src.util.logger import Log
from src.util.response_serializers import api_fail, i18n_text


LOGIN_FAILURE_PREFIX = "auth_login_failure"
FORCED_CAPTCHA_FAILED_COUNT = 1_000_000_000
CAPTCHA_REQUIRED_MESSAGE = "请先完成验证码验证"
INVALID_CAPTCHA_MESSAGE = "验证码错误，请重新输入"
CAPTCHA_PROVIDER_ERROR_MESSAGE = "验证码服务不可用，请联系管理员"


def _atomic_increment(key: str, ttl_seconds: int) -> int:
    """原子自增计数器；并发请求不会互相覆盖。

    先用 ``cache.add`` 原子初始化，再走后端 ``incr``（Redis 为 INCRBY、LocMem
    在进程锁内自增），避免 ``get + 1 + set`` 在并发下只推进一次计数。
    后端不支持 ``incr`` 时降级为非原子写并记录告警，绝不静默丢失计数。

    Args:
        key: 缓存键。
        ttl_seconds: 计数窗口有效期。

    Returns:
        自增后的计数值。
    """
    ttl = max(1, int(ttl_seconds or 300))
    try:
        cache.add(key, 0, ttl)
        return int(cache.incr(key))
    except ValueError:
        # 历史值不是整数（旧版本写入的字符串等）：重置为本次失败。
        cache.set(key, 1, ttl)
        return 1
    except Exception as exc:
        Log.warning(f"登录失败计数原子自增不可用，降级为非原子写: key={key} error={exc}")
        count = int(cache.get(key) or 0) + 1
        cache.set(key, count, ttl)
        return count


def get_login_failure_count(ip: str, username: str = "") -> int:
    """读取累计登录失败次数。

    Args:
        ip: 客户端 IP。
        username: 用户名，为空时仅按 IP 维度计数。

    Returns:
        累计失败次数；无记录时返回 0。
    """
    return int(cache.get(_failure_key(ip, username)) or 0)


def record_login_failure(ip: str, username: str = "", ttl_seconds: int = 300) -> int:
    """记录一次登录失败（原子自增），返回累计失败次数。"""
    return _atomic_increment(_failure_key(ip, username), ttl_seconds)


def record_login_ip_failure(ip: str, ttl_seconds: int = 300) -> int:
    """记录按 IP 维度的登录/2FA 失败（原子自增），返回累计次数。"""
    return _atomic_increment(f"{CACHE_KEY_USER_TEMP_LIMIT}_{ip}", ttl_seconds)


def clear_login_failure(ip: str, username: str = "") -> None:
    """清除登录失败计数记录。

    Args:
        ip: 客户端 IP。
        username: 用户名，为空时仅清除 IP 维度记录。
    """
    cache.delete(_failure_key(ip, username))


def enforce_login_captcha(request, username: str, failed_count: int):
    """登录入口按失败次数阈值强制执行验证码校验。

    Args:
        request: 登录请求对象。
        username: 登录用户名。
        failed_count: 当前累计失败次数。

    Returns:
        无需验证码或已验证通过时返回 None（放行）；否则返回带验证码
        challenge 的失败响应。
    """
    result = _run_login_captcha_check(request, username, failed_count, include_request_data=True)
    if not isinstance(result, dict) or not result.get("required"):
        return None
    if result.get("verified"):
        return None

    code = result.get("code")
    if code == "INVALID_CAPTCHA":
        message = INVALID_CAPTCHA_MESSAGE
        msg_key = "api.auth.invalidCaptcha"
        http_status = 401
    elif _is_provider_error_code(code):
        message = CAPTCHA_PROVIDER_ERROR_MESSAGE
        msg_key = "api.auth.captchaProviderError"
        http_status = 500
    else:
        message = result.get("msg") or CAPTCHA_REQUIRED_MESSAGE
        msg_key = "api.auth.captchaRequired"
        http_status = 400
    return api_fail(
        message=i18n_text(msg_key, fallback=message),
        code=code or "CAPTCHA_REQUIRED",
        http_status=http_status,
        requireCaptcha=True,
        captcha=result.get("captcha") or {},
    )


def enforce_password_reset_captcha(request):
    """强制校验忘记密码入口的人机验证，不受登录失败阈值影响。

    验证码整体关闭或服务商判定本次无需作答时返回 ``None``（放行）；只有
    服务商异常才返回 503，避免把「无需验证码」误报成服务不可用。
    """
    result = _run_login_captcha_check(
        request,
        "",
        FORCED_CAPTCHA_FAILED_COUNT,
        include_request_data=True,
    )
    if not isinstance(result, dict):
        return api_fail(
            message=i18n_text(
                "api.auth.captchaProviderError",
                fallback=CAPTCHA_PROVIDER_ERROR_MESSAGE,
            ),
            code="CAPTCHA_PROVIDER_ERROR",
            http_status=503,
            requireCaptcha=True,
            captcha={},
        )
    if not result.get("required"):
        if _is_provider_error_code(result.get("code")):
            return api_fail(
                message=i18n_text(
                    "api.auth.captchaProviderError",
                    fallback=CAPTCHA_PROVIDER_ERROR_MESSAGE,
                ),
                code="CAPTCHA_PROVIDER_ERROR",
                http_status=503,
                requireCaptcha=True,
                captcha=result.get("captcha") or {},
            )
        return None
    if result.get("verified"):
        return None

    code = result.get("code")
    if code == "INVALID_CAPTCHA":
        message = INVALID_CAPTCHA_MESSAGE
        msg_key = "api.auth.invalidCaptcha"
        http_status = 401
    elif _is_provider_error_code(code):
        message = CAPTCHA_PROVIDER_ERROR_MESSAGE
        msg_key = "api.auth.captchaProviderError"
        http_status = 500
    else:
        message = result.get("msg") or CAPTCHA_REQUIRED_MESSAGE
        msg_key = "api.auth.captchaRequired"
        http_status = 400
    return api_fail(
        message=i18n_text(msg_key, fallback=message),
        code=code or "CAPTCHA_REQUIRED",
        http_status=http_status,
        requireCaptcha=True,
        captcha=result.get("captcha") or {},
    )


def get_required_captcha_challenge(request) -> dict[str, Any] | None:
    """获取强制验证码 Challenge，供匿名高风险入口渲染。

    返回值区分两种「无 challenge」：验证码整体关闭或服务商判定本次无需作答
    时返回 ``{"requireCaptcha": False}``；服务商异常或配置缺失时返回 ``None``，
    调用方据此返回错误页，不能把「不需要验证码」误报成服务不可用。
    """
    result = _run_login_captcha_check(
        request,
        "",
        FORCED_CAPTCHA_FAILED_COUNT,
        include_request_data=False,
    )
    if not isinstance(result, dict):
        return None
    if not result.get("required") or result.get("verified"):
        if _is_provider_error_code(result.get("code")):
            return None
        return {"requireCaptcha": False, "captcha": {}}
    captcha = result.get("captcha") or {}
    if isinstance(captcha, dict) and captcha.get("provider_error"):
        return None
    return {"requireCaptcha": True, "captcha": captcha}


def get_login_captcha_challenge(request, username: str, failed_count: int) -> dict[str, Any] | None:
    """获取登录页所需的验证码 challenge。

    Args:
        request: 登录请求对象。
        username: 登录用户名。
        failed_count: 当前累计失败次数。

    Returns:
        无需验证码或已验证时返回 None；否则返回含 requireCaptcha 与 captcha 的字典。
    """
    result = _run_login_captcha_check(request, username, failed_count, include_request_data=False)
    if not isinstance(result, dict) or not result.get("required") or result.get("verified"):
        return None
    return {"requireCaptcha": True, "captcha": result.get("captcha") or {}}


def _run_login_captcha_check(
    request,
    username: str,
    failed_count: int,
    include_request_data: bool = True,
) -> dict[str, Any] | None:
    """组装上下文并调用验证码注册表的登录前校验 Hook。

    Args:
        request: 请求对象。
        username: 用户名。
        failed_count: 累计失败次数。
        include_request_data: 是否携带请求体数据到上下文。

    Returns:
        Hook 结果字典；注册表异常时返回 None（按未启用处理）。
    """
    payload = {
        "stage": "before_password_verify",
        "username": username,
        "ip": getClientIp(request),
        "failed_count": int(failed_count or 0),
        "request_data": dict(request.data or {}) if include_request_data else {},
        "headers": _public_headers(request),
    }
    try:
        return captcha_registry.before_login_password_verify(payload)
    except Exception as exc:
        Log.warning(f"登录验证码校验失败，已按未启用处理: {exc}")
        return None


def _failure_key(ip: str, username: str = "") -> str:
    """构造登录失败计数的缓存键（IP 维度，可选叠加用户名）。

    Args:
        ip: 客户端 IP。
        username: 用户名，为空时键仅含 IP。

    Returns:
        缓存键字符串。
    """
    normalized_ip = str(ip or "unknown").strip() or "unknown"
    normalized_username = str(username or "").strip().lower()
    if normalized_username:
        return f"{LOGIN_FAILURE_PREFIX}:{normalized_ip}:{normalized_username}"
    return f"{LOGIN_FAILURE_PREFIX}:{normalized_ip}"


def _is_provider_error_code(code) -> bool:
    """判断错误码是否属于验证码服务商错误（CAPTCHA_PROVIDER_ 前缀）。"""
    return str(code or "").startswith("CAPTCHA_PROVIDER_")


def _public_headers(request) -> dict[str, str]:
    """提取白名单内的公开请求头，供验证码插件上下文使用。

    Args:
        request: 请求对象。

    Returns:
        非空的白名单请求头字典。
    """
    names = (
        "HTTP_USER_AGENT",
        "HTTP_ACCEPT_LANGUAGE",
        "HTTP_CF_CONNECTING_IP",
        "HTTP_X_FORWARDED_FOR",
        "REMOTE_ADDR",
    )
    return {name: str(request.META.get(name) or "") for name in names if request.META.get(name)}
