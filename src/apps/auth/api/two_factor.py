from django.http import HttpRequest, HttpResponse

from src.apps.auth.models import TwoFactorRecoveryCode
from src.apps.auth.services.two_factor import (
    confirm_two_factor_bind,
    get_two_factor_state,
    send_two_factor_challenge,
    start_two_factor_bind,
    unbind_two_factor,
    verify_two_factor,
)
from src.apps.core.two_factor.registry import two_factor_registry
from src.apps.core.two_factor.trust import revoke_trust, trust_remaining
from src.apps.user_manager.api._current_user import resolve_current_user
from src.apps.user_manager.util.userUtils import verify_username_and_password
from src.util.Request import RequestLoadQuery
from src.util.logger import Log
from src.util.messages import (
    MSG_OTP_BIND_FAILED,
    MSG_OTP_BIND_STATE_INVALID,
    MSG_OTP_BIND_SUCCESS,
    MSG_OTP_VERIFY_FAILED,
    MSG_PARAMS_INCOMPLETE,
    MSG_TWO_FACTOR_STEPUP_CODE_REQUIRED,
    MSG_TWO_FACTOR_STEPUP_PASSWORD_FAILED,
)
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text


def state(request: HttpRequest) -> HttpResponse:
    """返回当前用户的二次验证状态，并附带信任窗剩余秒数。

    Args:
        request: 已认证的传入 HTTP 请求对象。

    Returns:
        包含 2FA 状态与 ``trust_remaining`` 的响应；用户解析失败时返回错误响应。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    data = dict(get_two_factor_state(user, request=request))
    data["trust_remaining"] = trust_remaining(int(user.id or 0))
    return api_success(data=data)


def providers(request: HttpRequest) -> HttpResponse:
    """列出已注册的二次验证服务商。

    Args:
        request: 携带可选 ``include_disabled`` 查询参数的 HTTP 请求对象。

    Returns:
        包含服务商列表的成功响应。
    """
    query = RequestLoadQuery(request)
    include_disabled = str(query.get("include_disabled") or "").lower() in ("1", "true", "yes")
    return api_success(data={
        "list": two_factor_registry.list_providers(include_disabled=include_disabled),
    })


def bind_start(request: HttpRequest) -> HttpResponse:
    """为当前用户启动二次验证方式绑定。

    Args:
        request: 携带可选 ``method`` 参数的已认证 HTTP 请求对象。

    Returns:
        包含绑定材料（二维码、密钥、challenge）的响应，失败时返回错误响应。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    data = request.validated_data or {}
    method = data.get("method") or RequestLoadQuery(request).get("method") or "totp"
    result = start_two_factor_bind(user, request=request, method=method)
    if not result.get("success"):
        return api_fail(message=i18n_text(MSG_OTP_BIND_STATE_INVALID, fallback=result.get("msg") or "绑定错误，请尝试重新绑定"))
    return api_success(data={
        "method": result.get("method", method),
        "qrcode": result.get("qrcode", ""),
        "secret": result.get("secret", ""),
        "challenge": result.get("challenge", {}),
    })


def bind_confirm(request: HttpRequest) -> HttpResponse:
    """使用验证码确认二次验证方式绑定。

    Args:
        request: 携带已校验 ``method`` 与 ``code`` 的已认证 HTTP 请求对象。

    Returns:
        确认绑定成功的响应，失败时返回错误响应。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    data = request.validated_data or {}
    method = data.get("method") or "totp"
    code = data.get("code") or ""
    if not code:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    result = confirm_two_factor_bind(user, code, request=request, method=method)
    if result.get("success"):
        return api_success(data={"method": result.get("method", method)}, message=i18n_text(MSG_OTP_BIND_SUCCESS, fallback="绑定成功"))
    return api_fail(message=i18n_text(MSG_OTP_BIND_FAILED, fallback=result.get("msg") or "绑定失败，请检查验证码"))


def verify(request: HttpRequest) -> HttpResponse:
    """校验二次验证码，并按请求登记 step-up 信任窗。

    ``trust_seconds`` 由前端让用户显式选择（10 分钟 / 1 小时 / 4 小时）：
    校验成功后在该时长内继续 step-up 操作不再要求输码。传 ``0`` 表示「仅本次」，
    不登记窗口；不传则使用默认窗口（1 小时），上限受安全设置约束。

    Args:
        request: 已认证的传入 HTTP 请求对象（GET 或 POST）。

    Returns:
        成功时返回包含 ``trust_remaining`` 的响应；参数缺失或验证失败时返回错误响应。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    if request.method == "GET":
        params = RequestLoadQuery(request)
        code = params.get("code")
        method = params.get("method") or ""
        trust_seconds = params.get("trust_seconds")
    else:
        data = request.validated_data or {}
        code = data.get("code")
        method = data.get("method") or ""
        trust_seconds = data.get("trust_seconds")
    if not code:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if verify_two_factor(
        user, code, request=request, purpose="operation",
        method=method, trust_seconds=trust_seconds,
    ):
        return api_success(data={"trust_remaining": trust_remaining(int(user.id or 0))})
    return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="验证失败，请检查您的二次验证凭证是否正确"))


def unbind(request: HttpRequest) -> HttpResponse:
    """校验二次验证码、解绑对应方式并吊销信任窗。

    Args:
        request: 携带已校验 ``method`` 与 ``code`` 的已认证 HTTP 请求对象。

    Returns:
        返回解绑结果的响应，参数缺失或验证失败时返回错误响应。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    data = request.validated_data or {}
    method = data.get("method") or "totp"
    code = data.get("code") or ""
    if not code:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if not verify_two_factor(user, code, request=request, purpose="unbind", method=method):
        return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败，请检查您的二次验证凭证"))
    result = unbind_two_factor(user, request=request, method=method)
    if not result.get("success"):
        return api_fail(message=result.get("msg") or i18n_text(MSG_OTP_VERIFY_FAILED, fallback="操作验证失败"))
    # 解绑后信任窗必须失效：窗口是「第二因子已验证」的凭据，因子已不存在，
    # 留着它等于给已解绑状态留了一段免验证期。
    revoke_trust(int(user.id or 0))
    return api_success(data={"status": 1, "method": result.get("method", method)})


def recovery_codes_generate(request: HttpRequest) -> HttpResponse:
    """生成新的 2FA 恢复码（需要 step-up 验证：密码 + OTP/恢复码）。

    安全流程：
        1. 校验当前密码。
        2. 校验 OTP 验证码或已有恢复码。
        3. 校验通过后生成新恢复码。
        4. 记录日志。

    Args:
        request: 携带已校验 step-up 字段的已认证 HTTP 请求对象。

    Returns:
        包含明文恢复码与数量的响应；step-up 验证失败时返回 403。
    """
    user, error = resolve_current_user(request)
    if error:
        return error

    data = request.validated_data or {}
    password = str(data.get("password") or "").strip()
    otp_code = str(data.get("otp_code") or "").strip()
    recovery_code = str(data.get("recovery_code") or "").strip()

    if not password or not verify_username_and_password(user, password):
        return api_fail(
            message=i18n_text(MSG_TWO_FACTOR_STEPUP_PASSWORD_FAILED, fallback="密码验证失败"),
            http_status=403,
        )

    code = otp_code or recovery_code
    if not code:
        return api_fail(
            message=i18n_text(MSG_TWO_FACTOR_STEPUP_CODE_REQUIRED, fallback="需要提供 OTP 验证码或恢复码"),
            http_status=403,
        )

    if not verify_two_factor(user, code, request=request, purpose="recovery_code_generation"):
        return api_fail(
            message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="二次验证失败"),
            http_status=403,
        )

    codes = TwoFactorRecoveryCode.generate_codes_for_user(user)

    Log.info(f"用户 {user.id} 重新生成 2FA 恢复码")

    return api_success(data={"codes": codes, "count": len(codes)})


def recovery_codes_list(request: HttpRequest) -> HttpResponse:
    """列出当前用户剩余可用与总计的 2FA 恢复码数量。

    Args:
        request: 已认证的传入 HTTP 请求对象。

    Returns:
        包含 ``remaining`` 与 ``total`` 计数的成功响应。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    remaining = TwoFactorRecoveryCode.remaining_count(user)
    total = TwoFactorRecoveryCode.CODE_COUNT
    return api_success(data={"remaining": remaining, "total": total})


def challenge(request: HttpRequest) -> HttpResponse:
    """触发下发二次验证 challenge（如邮件或短信验证码）。

    Args:
        request: 携带可选 ``method`` 与 ``purpose`` 的已认证 HTTP 请求对象。

    Returns:
        包含方式与 ``challenge_required`` 标志的响应，失败时返回错误响应。
    """
    user, error = resolve_current_user(request)
    if error:
        return error
    data = request.validated_data or {}
    method = data.get("method") or RequestLoadQuery(request).get("method") or ""
    purpose = data.get("purpose") or "login"
    result = send_two_factor_challenge(user, request=request, method=method, purpose=purpose)
    if not result.get("success"):
        return api_fail(message=result.get("msg") or i18n_text(MSG_OTP_VERIFY_FAILED, fallback="发送验证码失败"))
    return api_success(data={
        "method": result.get("method", method),
        "challenge_required": result.get("challenge_required", True),
    })
