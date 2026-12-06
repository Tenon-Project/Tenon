from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from django.apps import apps

from src.apps.core.two_factor.registry import two_factor_registry
from src.apps.core.two_factor.trust import grant_trust, resolve_grant_seconds, trust_active
from src.util.Request import getClientIp
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request

#: 允许授予信任窗的用途。只有"会话内的再次确认"类 step-up 才共享窗口：
#: - `operation`：Agent 审批、修改安全设置等操作前确认；
#: - `approval_emergency`：核心审批（会签）的紧急确认。
#: **解绑 2FA、生成恢复码不在其中**——那些操作必须每次实核，共享窗口等于
#: 给它们开豁免，而它们恰恰是账户安全的关键操作。
TRUST_GRANTING_PURPOSES = frozenset({"operation", "approval_emergency"})


@dataclass(frozen=True)
class TwoFactorUserSnapshot:
    id: int
    username: str
    real_name: str
    email: str
    is_new_user: bool


@dataclass(frozen=True)
class TwoFactorRequestSnapshot:
    ip: str
    path: str
    user_agent: str
    purpose: str


def _config():
    return apps.get_app_config("setting").get_config()


def _config_value(value):
    try:
        return value.unwrap()
    except AttributeError:
        return value


def _site_name() -> str:
    try:
        return str(_config_value(_config().base.website_name) or "Tenon")
    except Exception:
        return "Tenon"


def _force_required() -> bool:
    try:
        return bool(_config_value(_config().security.force_otp_bind))
    except Exception:
        return False


def _user_snapshot(user) -> dict[str, Any]:
    if user is None:
        return {}
    return asdict(TwoFactorUserSnapshot(
        id=int(user.id or 0),
        username=str(user.userName or ""),
        real_name=str(user.realName or ""),
        email=str(user.email or ""),
        is_new_user=bool(user.isNewUser),
    ))


def _request_snapshot(request, purpose: str) -> dict[str, Any]:
    if request is None:
        return asdict(TwoFactorRequestSnapshot(ip="", path="", user_agent="", purpose=purpose))
    return asdict(TwoFactorRequestSnapshot(
        ip=str(getClientIp(request) or ""),
        path=str(request.path or request.path_info or ""),
        user_agent=str(request.META.get("HTTP_USER_AGENT", "") or ""),
        purpose=purpose,
    ))


def _request_data(request) -> dict[str, Any]:
    if request is None:
        return {}
    try:
        data = request.validated_data
    except AttributeError:
        data = request.data
    if data is None:
        data = request.data
    return dict(data or {}) if isinstance(data, dict) else {}


def _trigger_core_hook(hook_name: str, payload: dict[str, Any]) -> dict[str, Any] | None:
    """将认证服务生成的用户快照交给核心二次验证入口。"""
    user = payload.get("user") if isinstance(payload, dict) else {}
    actor_user_id = int(user.get("id") or 0) if isinstance(user, dict) else 0
    return two_factor_registry.invoke_for_user(
        hook_name,
        payload,
        actor_user_id=actor_user_id or None,
    )


def _payload(user, request=None, purpose: str = "operation", **extra) -> dict[str, Any]:
    data = {
        "user": _user_snapshot(user),
        "request": _request_snapshot(request, purpose),
        "request_data": _request_data(request),
        "site_name": _site_name(),
        "force_required": _force_required(),
    }
    data.update(extra)
    return data


def get_two_factor_state(user, request=None, purpose: str = "operation") -> dict[str, Any]:
    result = _trigger_core_hook("user_state", _payload(user, request, purpose))
    if not result:
        return {
            "enabled": False,
            "bound": False,
            "required": False,
            "methods": [],
            "preferred_method": "",
            "available_methods": [],
        }
    result.setdefault("enabled", True)
    result.setdefault("bound", False)
    result.setdefault("required", bool(result.get("bound")))
    result.setdefault("methods", [])
    result.setdefault("available_methods", [])
    return result


def user_has_two_factor(user) -> bool:
    return bool(get_two_factor_state(user).get("bound"))


def user_two_factor_methods(user) -> list[dict[str, Any]]:
    state = get_two_factor_state(user)
    methods = state.get("methods")
    return methods if isinstance(methods, list) else []


def login_two_factor_required(user) -> bool:
    state = get_two_factor_state(user, purpose="login")
    return bool(state.get("enabled") and state.get("bound"))


def verify_two_factor(
    user,
    code: str | None,
    *,
    request=None,
    purpose: str = "operation",
    method: str = "",
    force_required: bool | None = None,
    trust_seconds: int | None = None,
    strict: bool = False,
) -> bool:
    """校验一次二次验证码，成功时按需登记信任窗。

    **本函数只做校验，不读取信任窗**。是否因信任窗而跳过验证由调用方
    （各 step-up 门控点）通过 `trust_active()` 显式决定——把它藏进这里
    会让"解绑 2FA""生成恢复码"这类本应每次都验的路径也获得豁免，而那
    正是最不能豁免的操作。

    Parameters
    ----------
    user:
        待验证用户。
    code:
        验证码；恢复码亦可。
    request:
        原始请求（供适配器做风控）。
    purpose:
        用途（operation / unbind / ...）。
    method:
        指定验证方式。
    force_required:
        覆盖"是否需要验证"的判定。
    trust_seconds:
        校验成功后登记的窗口时长；None 表示不登记（默认，保持既有调用方
        语义不变）。只有 `purpose="operation"` 才登记——审批与设置修改
        属于"会话内的再次确认"，可以共享窗口；其它用途（解绑、恢复码）
        必须每次实核。
    strict:
        fail-closed 口径。True 时用户**未绑定任何二次验证方式一律判失败**
        （即使提交了正确的码），用于"创建/轮换外部 API 凭据、签发工具
        grant、MCP step-up consent"这类把 2FA 码当作提权物证的路径。
        默认 False 保持"未绑定免验"的既有兼容语义。

    Returns
    -------
    bool
        是否通过。
    """
    state = get_two_factor_state(user, request=request, purpose=purpose)
    required = bool(state.get("bound")) or (_force_required() if force_required is None else bool(force_required))
    if not required:
        return not strict
    if not code:
        return False

    result = _trigger_core_hook("verify", _payload(
        user,
        request,
        purpose,
        code=str(code or ""),
        method=str(method or ""),
        force_required=required,
    ))
    if result and result.get("success"):
        # 只在**验证成功之后**登记窗口：先登记再校验会让验证失败也获得信任。
        if trust_seconds is not None and purpose in TRUST_GRANTING_PURPOSES:
            grant_trust(
                int(getattr(user, "id", 0) or 0),
                seconds=resolve_grant_seconds(trust_seconds),
            )
        return True

    # 主验证失败，回退到一次性恢复码
    try:
        from src.apps.auth.models import TwoFactorRecoveryCode

        if TwoFactorRecoveryCode.verify_and_consume(user, str(code)):
            # 恢复码同样算一次有效 step-up，按同一口径授予窗口。
            if trust_seconds is not None and purpose in TRUST_GRANTING_PURPOSES:
                grant_trust(
                    int(getattr(user, "id", 0) or 0),
                    seconds=resolve_grant_seconds(trust_seconds),
                )
            return True
    except Exception as exc:
        Log.warning(f"二次验证恢复码校验失败，继续返回验证失败: {exc}")
    return False


def verify_two_factor_for_request(
    request,
    code: str | None,
    *,
    purpose: str = "operation",
    method: str = "",
    trust_seconds: int | None = None,
    allow_trust_window: bool = False,
    strict: bool = False,
) -> bool:
    """按请求上下文校验二次验证，可选地尊重信任窗。

    `allow_trust_window=True` 时先查窗口：窗内免输码（调用方是"会话内的
    再次确认"类路径，如修改安全设置）。默认 False 表示每次都实核——
    解绑、恢复码生成这类操作不能因为刚验过就放行。

    Parameters
    ----------
    request:
        原始请求。
    code:
        验证码。
    purpose:
        用途。
    method:
        验证方式。
    trust_seconds:
        成功后登记的窗口时长。
    allow_trust_window:
        是否允许命中信任窗跳过验证。
    strict:
        fail-closed：未绑定二次验证方式的用户一律判失败（见
        :func:`verify_two_factor` 同名参数）。

    Returns
    -------
    bool
        是否通过。
    """
    from src.apps.user_manager.util.userUtils import get_user_by_id

    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid) if uid else None
    if not user:
        return False
    if allow_trust_window and purpose == "operation" and trust_active(int(getattr(user, "id", 0) or 0)):
        Log.debug(f"[2FA] 请求路径命中信任窗，跳过重复验证 user={uid}")
        return True
    return verify_two_factor(
        user, code, request=request, purpose=purpose, method=method,
        trust_seconds=trust_seconds, strict=strict,
    )


def start_two_factor_bind(user, *, request=None, method: str = "totp", purpose: str = "bind") -> dict[str, Any]:
    result = _trigger_core_hook("bind_start", _payload(
        user,
        request,
        purpose,
        method=str(method or "totp"),
    ))
    if not result:
        return {
            "success": False,
            "code": "2FA_UNAVAILABLE",
            "msg": "二次验证插件不可用",
        }
    return result


def confirm_two_factor_bind(
    user,
    code: str | None,
    *,
    request=None,
    method: str = "totp",
    purpose: str = "bind",
) -> dict[str, Any]:
    result = _trigger_core_hook("bind_confirm", _payload(
        user,
        request,
        purpose,
        code=str(code or ""),
        method=str(method or "totp"),
    ))
    if not result:
        return {
            "success": False,
            "code": "2FA_UNAVAILABLE",
            "msg": "二次验证插件不可用",
        }
    return result


def unbind_two_factor(
    user,
    *,
    request=None,
    method: str = "totp",
    purpose: str = "unbind",
) -> dict[str, Any]:
    result = _trigger_core_hook("unbind", _payload(
        user,
        request,
        purpose,
        method=str(method or "totp"),
    ))
    if not result:
        return {
            "success": False,
            "code": "2FA_UNAVAILABLE",
            "msg": "二次验证插件不可用",
        }
    return result


def send_two_factor_challenge(
    user,
    *,
    request=None,
    method: str = "",
    purpose: str = "operation",
) -> dict[str, Any]:
    result = _trigger_core_hook("challenge", _payload(
        user,
        request,
        purpose,
        method=str(method or ""),
    ))
    if not result:
        return {
            "success": False,
            "code": "2FA_UNAVAILABLE",
            "msg": "二次验证插件不可用",
        }
    return result
