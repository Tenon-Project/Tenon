from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

from django.apps import apps

from src.apps.core.two_factor.registry import two_factor_registry
from src.apps.core.two_factor.trust import grant_trust, resolve_grant_seconds, trust_active
from src.util.Request import getClientIp
from src.util.logger import Log
from src.util.requestUtils import get_user_id_from_request

#: 允许授予信任窗的用途。只有「会话内的再次确认」类 step-up 才共享窗口：
#: - ``operation``：Agent 审批、修改安全设置等操作前确认；
#: - ``approval_emergency``：核心审批（会签）的紧急确认。
#: 解绑 2FA 与生成恢复码不在其中——这些关键账户安全操作必须每次实核。
TRUST_GRANTING_PURPOSES = frozenset({"operation", "approval_emergency"})


@dataclass(frozen=True)
class TwoFactorUserSnapshot:
    """传递给 2FA 适配器的不可变用户属性快照。"""

    id: int
    username: str
    real_name: str
    email: str
    is_new_user: bool


@dataclass(frozen=True)
class TwoFactorRequestSnapshot:
    """传递给 2FA 适配器的不可变请求上下文快照。"""

    ip: str
    path: str
    user_agent: str
    purpose: str


def _config():
    """惰性获取当前生效的系统配置对象。

    Returns:
        已加载的系统配置对象。
    """
    return apps.get_app_config("setting").get_config()


def _config_value(value):
    """若存在 ``unwrap()`` 则解包配置项，否则原样返回。

    Args:
        value: 配置项包装对象或普通值。

    Returns:
        解包后的配置值。
    """
    try:
        return value.unwrap()
    except AttributeError:
        return value


def _site_name() -> str:
    """读取配置的站点名称，默认回退为 ``"Tenon"``。

    Returns:
        站点显示名称字符串。
    """
    try:
        return str(_config_value(_config().base.website_name) or "Tenon")
    except Exception:
        return "Tenon"


def _force_required() -> bool:
    """读取全局安全设置是否强制要求绑定 OTP/2FA。

    Returns:
        启用强制绑定时返回 ``True``，否则返回 ``False``。
    """
    try:
        return bool(_config_value(_config().security.force_otp_bind))
    except Exception:
        return False


def _user_snapshot(user) -> dict[str, Any]:
    """为用户对象构造可序列化的快照字典。

    Args:
        user: 用户模型实例或 ``None``。

    Returns:
        快照字典；``user`` 为 ``None`` 时返回 ``{}``。
    """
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
    """为请求与验证用途构造可序列化的快照字典。

    Args:
        request: 传入的 HTTP/DRF 请求对象或 ``None``。
        purpose: 验证用途字符串。

    Returns:
        请求上下文快照字典。
    """
    if request is None:
        return asdict(TwoFactorRequestSnapshot(ip="", path="", user_agent="", purpose=purpose))
    return asdict(TwoFactorRequestSnapshot(
        ip=str(getClientIp(request) or ""),
        path=str(request.path or request.path_info or ""),
        user_agent=str(request.META.get("HTTP_USER_AGENT", "") or ""),
        purpose=purpose,
    ))


def _request_data(request) -> dict[str, Any]:
    """从请求对象提取已校验或原始字典载荷数据。

    Args:
        request: 传入的 HTTP/DRF 请求对象或 ``None``。

    Returns:
        请求载荷字典副本，不可用时返回 ``{}``。
    """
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
    """将认证服务生成的用户快照交给核心二次验证注册表入口。

    Args:
        hook_name: 注册表 hook 名称（如 ``"user_state"``、``"verify"``）。
        payload: 为 2FA 适配器准备的快照载荷。

    Returns:
        适配器响应字典，不可用时返回 ``None``。
    """
    user = payload.get("user") if isinstance(payload, dict) else {}
    actor_user_id = int(user.get("id") or 0) if isinstance(user, dict) else 0
    return two_factor_registry.invoke_for_user(
        hook_name,
        payload,
        actor_user_id=actor_user_id or None,
    )


def _payload(user, request=None, purpose: str = "operation", **extra) -> dict[str, Any]:
    """组装传递给核心 2FA hook 的标准载荷字典。

    Args:
        user: 目标用户实例。
        request: 可选的传入 HTTP/DRF 请求对象。
        purpose: 验证用途字符串。
        **extra: 需合并的额外 hook 字段。

    Returns:
        hook 载荷字典。
    """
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
    """获取用户的规范化二次验证状态。

    Args:
        user: 目标用户实例。
        request: 可选的传入 HTTP/DRF 请求对象。
        purpose: 用于评估是否需要二次验证的上下文用途。

    Returns:
        包含 ``enabled``、``bound``、``required``、``methods``、``preferred_method`` 与 ``available_methods`` 的状态字典。
    """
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
    """判断用户是否至少绑定了一种二次验证方式。

    Args:
        user: 目标用户实例。

    Returns:
        已绑定时返回 ``True``，否则返回 ``False``。
    """
    return bool(get_two_factor_state(user).get("bound"))


def user_two_factor_methods(user) -> list[dict[str, Any]]:
    """返回用户已绑定的二次验证方式列表。

    Args:
        user: 目标用户实例。

    Returns:
        已绑定验证方式字典列表。
    """
    state = get_two_factor_state(user)
    methods = state.get("methods")
    return methods if isinstance(methods, list) else []


def users_two_factor_methods_batch(users: list) -> dict[int, list[dict[str, Any]]]:
    """批量获取多个用户的已绑定二次验证方式，避免每行重复读取配置与服务商状态。

    Args:
        users: 用户模型实例列表。

    Returns:
        用户 ID 到已绑定验证方式字典列表的映射。
    """
    if not users:
        return {}
    site_name = _site_name()
    force_required = _force_required()
    request_snap = _request_snapshot(None, "operation")
    users_with_payloads: list[tuple[int, dict[str, Any]]] = []
    for user in users:
        uid = int(getattr(user, "id", 0) or 0)
        if uid <= 0:
            continue
        users_with_payloads.append((
            uid,
            {
                "user": _user_snapshot(user),
                "request": request_snap,
                "request_data": {},
                "site_name": site_name,
                "force_required": force_required,
            },
        ))
    return two_factor_registry.batch_user_methods(users_with_payloads)


def login_two_factor_required(user) -> bool:
    """判断指定用户在登录阶段是否必须完成二次验证。

    Args:
        user: 目标用户实例。

    Returns:
        二次验证已启用且用户存在已绑定方式时返回 ``True``。
    """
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
    """校验一次二次验证码，成功时按需登记 step-up 信任窗。

    本函数仅做校验，不读取信任窗。是否因信任窗跳过验证由调用方（各 step-up 门控点）通过
    ``trust_active()`` 显式决定，避免解绑 2FA、生成恢复码等关键操作被误豁免。

    Args:
        user: 待验证的用户实例。
        code: 验证码或一次性恢复码。
        request: 可选的 HTTP/DRF 原始请求（供适配器做风控）。
        purpose: 验证用途（如 ``"operation"``、``"unbind"``）。
        method: 可选的指定二次验证方式标识。
        force_required: 可选覆盖「是否需要验证」的判定。
        trust_seconds: 校验成功后登记的窗口时长；``None`` 表示不登记。仅 ``TRUST_GRANTING_PURPOSES``
            内的用途允许授予窗口。
        strict: fail-closed 口径。为 ``True`` 时用户未绑定任何二次验证方式一律判失败
            （用于创建/轮换外部 API 凭据、签发工具 grant、MCP step-up consent 等提权路径）。
            默认为 ``False`` 保持既有兼容语义。

    Returns:
        验证通过返回 ``True``，否则返回 ``False``。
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
        # 仅在验证成功之后登记窗口，避免验证失败也获得信任。
        if trust_seconds is not None and purpose in TRUST_GRANTING_PURPOSES:
            grant_trust(
                int(getattr(user, "id", 0) or 0),
                seconds=resolve_grant_seconds(trust_seconds),
            )
        return True

    # 主验证失败，回退到一次性恢复码。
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

    ``allow_trust_window=True`` 时先查窗口：窗内对 ``purpose="operation"`` 免输码。
    默认 ``False`` 表示每次都实核，避免解绑、恢复码生成等敏感操作被跳过。

    Args:
        request: 标识用户的 HTTP/DRF 请求对象。
        code: 验证码或恢复码。
        purpose: 验证用途字符串。
        method: 可选的二次验证方式标识。
        trust_seconds: 校验成功后登记的窗口时长。
        allow_trust_window: 是否允许命中信任窗跳过验证。
        strict: 透传给 :func:`verify_two_factor` 的 fail-closed 标志。

    Returns:
        验证通过或命中允许的信任窗时返回 ``True``，否则返回 ``False``。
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
    """通过核心 2FA 注册表 hook 启动二次验证方式绑定。

    Args:
        user: 目标用户实例。
        request: 可选的传入 HTTP/DRF 请求对象。
        method: 二次验证方式标识（默认 ``"totp"``）。
        purpose: hook 用途字符串（默认 ``"bind"``）。

    Returns:
        适配器结果字典；若无插件响应则返回不可用错误字典。
    """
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
    """使用验证码确认二次验证方式绑定。

    Args:
        user: 目标用户实例。
        code: 用于完成绑定的验证码。
        request: 可选的传入 HTTP/DRF 请求对象。
        method: 二次验证方式标识（默认 ``"totp"``）。
        purpose: hook 用途字符串（默认 ``"bind"``）。

    Returns:
        适配器结果字典；若无插件响应则返回不可用错误字典。
    """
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
    """通过核心 2FA 注册表 hook 解绑用户的二次验证方式。

    Args:
        user: 目标用户实例。
        request: 可选的传入 HTTP/DRF 请求对象。
        method: 二次验证方式标识（默认 ``"totp"``）。
        purpose: hook 用途字符串（默认 ``"unbind"``）。

    Returns:
        适配器结果字典；若无插件响应则返回不可用错误字典。
    """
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
    """通过核心 2FA 注册表 hook 发送二次验证 challenge。

    Args:
        user: 目标用户实例。
        request: 可选的传入 HTTP/DRF 请求对象。
        method: 可选的二次验证方式标识。
        purpose: hook 用途字符串（默认 ``"operation"``）。

    Returns:
        适配器结果字典；若无插件响应则返回不可用错误字典。
    """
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
