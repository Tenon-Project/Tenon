"""邮箱验证码二次验证插件后端。

通过宿主消息中心向当前用户邮箱发送一次性验证码，用户绑定关系落在插件
私有仓储 ``UserEmailCodeBinding``。验证码正文与冷却状态存放在插件声明的
敏感缓存命名空间 ``challenge``；生命周期钩子负责向宿主二次验证注册中心
注册与注销本服务商。
"""
import hmac
import secrets
import time

from src.plugin_sdk import CacheKey, CreateRecord, DataFilter, DataQuery, Plugin, UpdateRecord
from src.plugin_sdk.logger import Log
from src.plugin_sdk.services.two_factor import register_adapter, unregister_adapter


PURPOSE_TEXT = {
    "two_factor_bind": "您正在绑定二次验证方式",
    "two_factor_unbind": "您正在解除绑定二次验证方式",
    "new_user_init": "您正在初始化账户并绑定二次验证方式",
}
ALLOWED_PURPOSES = frozenset({"two_factor_bind", "operation", "login", "unbind", "new_user_init"})

plugin = Plugin("auth-email-code")


def validate_install_auth_email_code_settings(params):
    """校验安装向导提交的邮箱验证码插件设置。

    Args:
        params: 安装参数字典；None 视为空字典。

    Returns:
        tuple[bool, str]: 首项为是否通过，次项为失败原因（通过时为空串）。
    """
    params = params or {}
    valid, msg = _validate_int_range(params, "auth_code_length", 4, 16, "验证码长度必须在4-16之间")
    if not valid:
        return valid, msg
    valid, msg = _validate_int_range(params, "auth_code_timeout", 1, 60, "验证码超时时间必须在1-60分钟之间")
    if not valid:
        return valid, msg
    return _validate_int_range(params, "auth_code_resend_interval", 10, 300, "验证码重发间隔必须在10-300秒之间")


def _validate_int_range(params, key, min_value, max_value, message):
    """校验单个整型设置项是否落在允许区间内。

    Args:
        params: 安装参数字典。
        key: 待校验的设置键。
        min_value: 允许的最小值。
        max_value: 允许的最大值。
        message: 校验失败时返回的提示文案。

    Returns:
        tuple[bool, str]: 首项为是否通过，次项为失败原因；未提交该项时视为通过。
    """
    if key not in params or params.get(key) in (None, ""):
        return True, ""
    value = params.get(key)
    if not isinstance(value, int) or value < min_value or value > max_value:
        return False, message
    return True, ""


@plugin.lifecycle("load")
def on_load(ctx):
    """插件加载时向宿主注册邮箱验证码服务商。

    Args:
        ctx: 插件宿主上下文。
    """
    register_adapter(_provider_definition(ctx))
    Log.info("邮箱验证码插件已加载")


@plugin.lifecycle("enable")
def on_enable(ctx):
    """插件启用时重新注册服务商，使设置变更立即生效。

    Args:
        ctx: 插件宿主上下文。
    """
    register_adapter(_provider_definition(ctx))


@plugin.lifecycle("disable")
def on_disable(_ctx):
    """插件禁用时注销服务商，停止参与二次验证。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    _unregister_provider()


@plugin.lifecycle("unload")
def on_unload(_ctx):
    """插件卸载时注销服务商并记录卸载日志。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    _unregister_provider()
    Log.info("邮箱验证码插件已卸载")


@plugin.plugin_hook("status", description="返回邮箱验证码插件是否可用。")
def status(ctx, payload=None, **_kwargs):
    """返回插件可用状态与当前验证码参数。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，本钩子未使用。

    Returns:
        dict: 含启用标记、验证码长度、有效期与重发间隔。
    """
    return _status(ctx)


@plugin.plugin_hook("user_state", description="返回指定用户是否已绑定邮箱验证码。")
def user_state(ctx, payload=None, **_kwargs):
    """查询当前用户的邮箱验证码绑定状态。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，本钩子未使用。

    Returns:
        dict: 含 ``bound``；已绑定且身份可用时附服务商公开信息。
    """
    user = _current_user(ctx)
    if not user:
        return {"bound": False}
    binding = _binding(ctx, confirmed=True)
    return {"bound": bool(binding), "method": _public_method(user, bound=bool(binding))}


@plugin.plugin_hook("bind_start", description="发送绑定邮箱验证码。")
def bind_start(ctx, payload=None, **_kwargs):
    """以「绑定二次验证」用途发送验证码，作为绑定流程的发起步骤。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，可含 ``request_data`` 等透传字段。

    Returns:
        dict: 发送成功时附 ``method`` 与 challenge 摘要；缺少邮箱或发送
        失败时返回对应失败信封。
    """
    user = _current_user(ctx)
    if not user:
        return _fail("EMAIL_2FA_TARGET_REQUIRED", "当前用户缺少邮箱，无法绑定邮箱验证码")
    result = send(ctx, {**dict(payload or {}), "purpose": "two_factor_bind"})
    if not result.get("success"):
        return result
    return {**result, "method": "email", "challenge_required": True, "challenge": _challenge_payload(ctx, result)}


@plugin.plugin_hook("bind_confirm", description="校验并确认邮箱验证码绑定。")
def bind_confirm(ctx, payload=None, **_kwargs):
    """校验绑定用途的验证码，并把已验证邮箱写入绑定记录。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含用户提交的验证码。

    Returns:
        dict: 校验通过时标记 ``method``；校验失败时透传失败信封。
    """
    user = _current_user(ctx)
    if not user:
        return _fail("EMAIL_2FA_TARGET_REQUIRED", "当前用户缺少邮箱，无法绑定邮箱验证码")
    result = verify(ctx, {**dict(payload or {}), "purpose": "two_factor_bind"})
    if not result.get("success"):
        return result
    repository = ctx.data.repository("UserEmailCodeBinding")
    binding = _binding(ctx, confirmed=None)
    if binding:
        repository.update(
            binding.key,
            UpdateRecord({"email": user["email"], "confirmed": True}),
            expected_version=binding.version,
        )
    else:
        repository.create(
            CreateRecord({"email": user["email"], "confirmed": True}),
            idempotency_key="bind-confirm",
        )
    return {"success": True, "method": "email"}


@plugin.plugin_hook("challenge", description="发送登录、操作或解绑使用的邮箱验证码。")
def challenge(ctx, payload=None, **_kwargs):
    """按指定用途向当前用户邮箱发送验证码。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含 ``purpose``；非绑定用途要求已存在绑定记录。

    Returns:
        dict: 发送成功时附 ``method`` 与 challenge 摘要；身份缺失、用途
        非法或未绑定时返回对应失败信封。
    """
    payload = dict(payload or {})
    user = _current_user(ctx)
    purpose = _two_factor_purpose(payload)
    if not user:
        return _fail("EMAIL_2FA_TARGET_REQUIRED", "当前用户缺少邮箱，无法发送邮箱验证码")
    if not purpose:
        return _fail("EMAIL_CODE_PURPOSE_INVALID", "验证码用途无效")
    if purpose != "two_factor_bind" and not _binding(ctx, confirmed=True):
        return _fail("EMAIL_2FA_NOT_BOUND", "当前用户未绑定邮箱验证码")
    result = send(ctx, {**payload, "purpose": purpose})
    if not result.get("success"):
        return result
    return {**result, "method": "email", "challenge_required": True, "challenge": _challenge_payload(ctx, result)}


@plugin.plugin_hook("unbind", description="删除当前用户邮箱验证码绑定。")
def unbind(ctx, payload=None, **_kwargs):
    """删除当前用户的邮箱验证码绑定记录。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，本钩子未使用。

    Returns:
        dict: 成功时标记 ``method``；身份不可用时返回失败信封。
    """
    if not _current_user(ctx):
        return _fail("EMAIL_2FA_USER_REQUIRED", "缺少用户信息")
    binding = _binding(ctx, confirmed=None)
    if binding:
        ctx.data.repository("UserEmailCodeBinding").delete(binding.key, expected_version=binding.version)
    return {"success": True, "method": "email"}


@plugin.plugin_hook("send", description="发送指定用途的一次性邮箱验证码。")
def send(ctx, payload=None, **_kwargs):
    """生成验证码、经宿主消息中心投递并写入冷却与有效期状态。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含 ``purpose``。

    Returns:
        dict: 成功时含验证码长度、重发间隔与有效期；插件未启用、身份缺失、
        用途非法、处于冷却期或发件失败时返回对应失败信封。
    """
    status_result = _status(ctx)
    if not status_result["enabled"]:
        return _fail("EMAIL_CODE_DISABLED", "邮箱验证码未启用")
    user = _current_user(ctx)
    purpose = _purpose(payload)
    if not user:
        return _fail("EMAIL_CODE_TARGET_REQUIRED", "当前用户缺少已验证邮箱")
    if not purpose:
        return _fail("EMAIL_CODE_PURPOSE_INVALID", "验证码用途无效")

    namespace = ctx.cache.namespace("challenge")
    key = _cache_key(user["id"], purpose)
    cached = namespace.get(key=key)
    now = time.time()
    if isinstance(cached, dict) and float(cached.get("cooldown_until") or 0) > now:
        seconds = max(1, int(float(cached["cooldown_until"]) - now))
        return {"success": False, "code": "EMAIL_CODE_COOLDOWN", "seconds": seconds, "interval": _resend_interval_seconds(ctx)}

    code = _generate_code(ctx)
    if not _send_auth_email(ctx, user, _content(ctx, code, purpose)):
        return _fail("EMAIL_CODE_SEND_FAILED", "发件失败")

    namespace.set(
        key=key,
        value={
            "code": code,
            "email": user["email"],
            "created_at": now,
            "cooldown_until": now + _resend_interval_seconds(ctx),
            "purpose": purpose,
        },
        ttl_seconds=_timeout_seconds(ctx),
    )
    return {
        "success": True,
        "code_len": _code_length(ctx),
        "interval": _resend_interval_seconds(ctx),
        "expires_in": _timeout_seconds(ctx),
    }


@plugin.plugin_hook("verify", description="校验指定用途的一次性邮箱验证码。")
def verify(ctx, payload=None, **_kwargs):
    """校验验证码并在通过后一次性消费该缓存条目。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含 ``purpose`` 与 ``code``。

    Returns:
        dict: 校验通过时含用途与邮箱；参数不全、用途非法、未绑定、验证码
        过期、邮箱变更或验证码错误时返回对应失败信封。
    """
    payload = dict(payload or {})
    user = _current_user(ctx)
    purpose = _purpose(payload)
    code = _code(payload)
    if not user or not code:
        return _fail("EMAIL_CODE_PARAMS_INCOMPLETE", "参数不完整")
    if not purpose:
        return _fail("EMAIL_CODE_PURPOSE_INVALID", "验证码用途无效")
    if purpose in {"login", "operation", "unbind"} and not _binding(ctx, confirmed=True):
        return _fail("EMAIL_2FA_NOT_BOUND", "当前用户未绑定邮箱验证码")

    namespace = ctx.cache.namespace("challenge")
    key = _cache_key(user["id"], purpose)
    cached = namespace.get(key=key)
    if not isinstance(cached, dict):
        return _fail("EMAIL_CODE_EXPIRED", "验证码已过期或不存在")
    if str(cached.get("email") or "") != user["email"]:
        return _fail("EMAIL_CODE_EMAIL_MISMATCH", "邮箱状态已变更，请重新获取验证码")
    if not hmac.compare_digest(str(cached.get("code") or ""), code):
        return _fail("EMAIL_CODE_INVALID", "验证码错误")

    namespace.delete(key=key)
    return {"success": True, "purpose": purpose, "email": user["email"], "method": "email"}


def _unregister_provider():
    """注销邮箱验证码服务商；注销失败仅告警，不向上抛出。"""
    try:
        unregister_adapter("email")
    except Exception as exc:
        Log.warning(f"注销邮箱验证码二次验证服务商失败: {exc}")


def _provider_definition(ctx):
    """组装注册到宿主二次验证中心的服务商定义与校验器样式。

    Args:
        ctx: 插件宿主上下文，用于读取启用开关与验证码参数。

    Returns:
        dict: 服务商定义，含钩子名、校验器样式与客户端配置。
    """
    state = _status(ctx)
    enabled = bool(state["enabled"])
    return {
        "id": "email", "name": "邮箱验证码", "type": "email_code", "icon": "mdi-email-lock-outline",
        "order": 20, "enabled": enabled, "configured": enabled, "missing_config": [],
        "plugin_id": "auth-email-code", "user_state_hook": "user_state", "verify_hook": "verify",
        "bind_start_hook": "bind_start", "bind_confirm_hook": "bind_confirm", "unbind_hook": "unbind",
        "challenge_hook": "challenge", "default_verifier_style": "email.code.inline",
        "verifier_styles": [
            {"id": "email.code.inline", "style": "code_input", "component": "builtin:two-factor-code", "layout": "inline", "title": "邮箱验证码", "description": "向当前用户邮箱发送一次性验证码。", "icon": "mdi-email-lock-outline", "order": 10, "scopes": ["login", "operation", "bind", "unbind"], "input": {"name": "code", "mode": "numeric", "length": _code_length(ctx), "autocomplete": "one-time-code"}, "challenge": {"required": True, "action_label": "发送验证码", "sent_label": "验证码已发送，请检查邮箱"}, "props": {"channel": "email"}},
        ],
        "client_config": {"input_mode": "numeric", "code_length": _code_length(ctx), "expires_in": _timeout_seconds(ctx), "interval": _resend_interval_seconds(ctx)},
    }


def _status(ctx):
    """汇总插件当前可用状态与验证码参数。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        dict: 含启用标记、验证码长度、重发间隔与有效期（秒）。
    """
    enabled = bool(ctx.settings.get("enabled", True))
    return {
        "success": True, "enabled": enabled, "available": enabled, "code_len": _code_length(ctx),
        "interval": _resend_interval_seconds(ctx), "expires_in": _timeout_seconds(ctx), "missing_dependency_hint": "",
    }


def _current_user(ctx):
    """读取当前最终用户的身份摘要，身份或邮箱不可用时返回 None。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        含主键、用户名、真实姓名与邮箱的字典；不可用时为 None。
    """
    try:
        profile = ctx.users.get_current_profile()
    except Exception:
        return None
    user_id = int(profile.user_id or 0)
    email = str(profile.email or "").strip()
    if not user_id or not email:
        return None
    return {
        "id": user_id,
        "username": str(profile.username or ""),
        "real_name": str(profile.real_name or ""),
        "email": email,
        "display_name": str(profile.real_name or profile.username or email),
    }


def _binding(ctx, *, confirmed):
    """读取当前用户的邮箱验证码绑定记录。

    Args:
        ctx: 插件宿主上下文。
        confirmed: True 只取已确认绑定，False 只取未确认绑定，None 不过滤。

    Returns:
        绑定记录；不存在时返回 None。
    """
    filters = () if confirmed is None else (DataFilter("confirmed", "eq", bool(confirmed)),)
    page = ctx.data.repository("UserEmailCodeBinding").list(DataQuery(filters=filters, page_size=1))
    return page.records[0] if page.records else None


def _cache_key(user_id, purpose):
    """构造验证码缓存键，按用户与用途隔离。

    Args:
        user_id: 当前用户主键。
        purpose: 验证码用途。

    Returns:
        缓存键对象。
    """
    return CacheKey({"user_id": int(user_id), "purpose": purpose})


def _code(payload):
    """从多种载荷形态中提取用户提交的验证码。

    Args:
        payload: 钩子载荷，验证码可能位于顶层 ``code``、``request_data.two_factor``
            或 ``request_data`` 的多个别名字段。

    Returns:
        去除首尾空白的验证码字符串；均缺失时返回空串。
    """
    payload = payload or {}
    if payload.get("code"):
        return str(payload["code"]).strip()
    request_data = payload.get("request_data") or {}
    two_factor = request_data.get("two_factor") if isinstance(request_data, dict) else {}
    if isinstance(two_factor, dict) and two_factor.get("code"):
        return str(two_factor["code"]).strip()
    return str(request_data.get("two_factor_code") or request_data.get("otp_code") or request_data.get("code") or "").strip() if isinstance(request_data, dict) else ""


def _purpose(payload):
    """解析并校验验证码用途，非法用途返回空串。

    Args:
        payload: 钩子载荷。

    Returns:
        白名单内的用途字符串；缺省为 ``operation``，非法时为空串。
    """
    purpose = str((payload or {}).get("purpose") or "operation").strip()
    return purpose if purpose in ALLOWED_PURPOSES else ""


def _two_factor_purpose(payload):
    """解析二次验证用途，并把历史绑定别名归一到 ``two_factor_bind``。

    Args:
        payload: 钩子载荷。

    Returns:
        白名单内的用途字符串；非法时为空串。
    """
    raw = str((payload or {}).get("purpose") or "operation").strip()
    if raw in {"bind", "new_user_bind"}:
        raw = "two_factor_bind"
    return raw if raw in ALLOWED_PURPOSES else ""


def _content(ctx, code, purpose):
    """按用途拼装验证码邮件正文。

    Args:
        ctx: 插件宿主上下文，用于读取有效期。
        code: 待发送的验证码。
        purpose: 验证码用途。

    Returns:
        邮件正文文本。
    """
    action = PURPOSE_TEXT.get(purpose, "您正在进行敏感操作")
    return f"【操作验证】验证码：{code}（{_timeout_minutes(ctx)}分钟内有效）。{action}，请勿将验证码告诉他人。"


def _send_auth_email(ctx, user, content):
    """经宿主消息中心向用户邮箱投递验证码正文。

    Args:
        ctx: 插件宿主上下文。
        user: 当前用户身份摘要。
        content: 邮件正文。

    Returns:
        至少投递成功一个收件人时返回 True。
    """
    result = ctx.messages.send_email({"user_ids": [user["id"]], "title": "需验证您的操作", "content": content})
    if isinstance(result, dict):
        return int(result.get("delivered_count") or 0) > 0
    return int(result.delivered_count or 0) > 0


def _generate_code(ctx):
    """生成密码学安全的数字验证码。

    Args:
        ctx: 插件宿主上下文，用于读取验证码长度。

    Returns:
        长度为配置值的数字字符串。
    """
    digits = "0123456789"
    return "".join(secrets.choice(digits) for _ in range(_code_length(ctx)))


def _code_length(ctx):
    """读取验证码长度设置并夹取到 4..16；设置非法时回落到 8。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        验证码位数。
    """
    try:
        return max(4, min(16, int(ctx.settings.get("code_length", 8))))
    except (TypeError, ValueError):
        return 8


def _timeout_minutes(ctx):
    """读取验证码有效期（分钟）并夹取到 1..60；设置非法时回落到 5。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        有效期分钟数。
    """
    try:
        return max(1, min(60, int(ctx.settings.get("timeout_minutes", 5))))
    except (TypeError, ValueError):
        return 5


def _timeout_seconds(ctx):
    """把有效期分钟换算为秒，供缓存 TTL 使用。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        有效期秒数。
    """
    return _timeout_minutes(ctx) * 60


def _resend_interval_seconds(ctx):
    """读取重发间隔（秒）并夹取到 10..300；设置非法时回落到 60。

    Args:
        ctx: 插件宿主上下文。

    Returns:
        重发间隔秒数。
    """
    try:
        return max(10, min(300, int(ctx.settings.get("resend_interval_seconds", 60))))
    except (TypeError, ValueError):
        return 60


def _challenge_payload(ctx, result):
    """由发送结果提取 challenge 摘要，供前端展示倒计时与提示。

    Args:
        ctx: 插件宿主上下文，用于补齐缺省值。
        result: 发送钩子的返回字典。

    Returns:
        含 ``required``/``sent``/``interval``/``expires_in``/``code_len`` 的字典。
    """
    return {
        "required": True,
        "sent": bool(result.get("success")),
        "interval": int(result.get("interval") or _resend_interval_seconds(ctx)),
        "expires_in": int(result.get("expires_in") or _timeout_seconds(ctx)),
        "code_len": int(result.get("code_len") or _code_length(ctx)),
    }


def _public_method(user, *, bound):
    """构造可对外暴露的服务商摘要，邮箱做掩码处理。

    Args:
        user: 当前用户身份摘要。
        bound: 当前用户是否已绑定。

    Returns:
        服务商公开信息字典。
    """
    return {
        "id": "email", "name": "邮箱验证码", "type": "email_code", "icon": "mdi-email-lock-outline",
        "bound": bool(bound), "challenge_required": True, "email_masked": _mask_email(user["email"]),
    }


def _mask_email(email):
    """掩码邮箱本地部分，避免在响应中回显完整地址。

    Args:
        email: 原始邮箱地址。

    Returns:
        掩码后的邮箱；缺少 ``@`` 时原样返回。
    """
    value = str(email or "").strip()
    if "@" not in value:
        return value
    name, domain = value.split("@", 1)
    masked = name[:1] + "*" if len(name) <= 2 else f"{name[:2]}***{name[-1:]}"
    return f"{masked}@{domain}"


def _fail(code, message):
    """构造统一的失败信封。

    Args:
        code: 机器可读的错误码。
        message: 面向用户的错误文案。

    Returns:
        含 ``success``/``code``/``msg`` 的字典。
    """
    return {"success": False, "code": code, "msg": message}
