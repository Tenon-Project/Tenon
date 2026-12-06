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
    params = params or {}
    valid, msg = _validate_int_range(params, "auth_code_length", 4, 16, "验证码长度必须在4-16之间")
    if not valid:
        return valid, msg
    valid, msg = _validate_int_range(params, "auth_code_timeout", 1, 60, "验证码超时时间必须在1-60分钟之间")
    if not valid:
        return valid, msg
    return _validate_int_range(params, "auth_code_resend_interval", 10, 300, "验证码重发间隔必须在10-300秒之间")


def _validate_int_range(params, key, min_value, max_value, message):
    if key not in params or params.get(key) in (None, ""):
        return True, ""
    value = params.get(key)
    if not isinstance(value, int) or value < min_value or value > max_value:
        return False, message
    return True, ""


@plugin.lifecycle("load")
def on_load(ctx):
    register_adapter(_provider_definition(ctx))
    Log.info("邮箱验证码插件已加载")


@plugin.lifecycle("enable")
def on_enable(ctx):
    register_adapter(_provider_definition(ctx))


@plugin.lifecycle("disable")
def on_disable(_ctx):
    _unregister_provider()


@plugin.lifecycle("unload")
def on_unload(_ctx):
    _unregister_provider()
    Log.info("邮箱验证码插件已卸载")


@plugin.plugin_hook("status", description="返回邮箱验证码插件是否可用。")
def status(ctx, payload=None, **_kwargs):
    return _status(ctx)


@plugin.plugin_hook("user_state", description="返回指定用户是否已绑定邮箱验证码。")
def user_state(ctx, payload=None, **_kwargs):
    user = _current_user(ctx)
    if not user:
        return {"bound": False}
    binding = _binding(ctx, confirmed=True)
    return {"bound": bool(binding), "method": _public_method(user, bound=bool(binding))}


@plugin.plugin_hook("bind_start", description="发送绑定邮箱验证码。")
def bind_start(ctx, payload=None, **_kwargs):
    user = _current_user(ctx)
    if not user:
        return _fail("EMAIL_2FA_TARGET_REQUIRED", "当前用户缺少邮箱，无法绑定邮箱验证码")
    result = send(ctx, {**dict(payload or {}), "purpose": "two_factor_bind"})
    if not result.get("success"):
        return result
    return {**result, "method": "email", "challenge_required": True, "challenge": _challenge_payload(ctx, result)}


@plugin.plugin_hook("bind_confirm", description="校验并确认邮箱验证码绑定。")
def bind_confirm(ctx, payload=None, **_kwargs):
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
    if not _current_user(ctx):
        return _fail("EMAIL_2FA_USER_REQUIRED", "缺少用户信息")
    binding = _binding(ctx, confirmed=None)
    if binding:
        ctx.data.repository("UserEmailCodeBinding").delete(binding.key, expected_version=binding.version)
    return {"success": True, "method": "email"}


@plugin.plugin_hook("send", description="发送指定用途的一次性邮箱验证码。")
def send(ctx, payload=None, **_kwargs):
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
    try:
        unregister_adapter("email")
    except Exception as exc:
        Log.warning(f"注销邮箱验证码二次验证服务商失败: {exc}")


def _provider_definition(ctx):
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
    enabled = bool(ctx.settings.get("enabled", True))
    return {
        "success": True, "enabled": enabled, "available": enabled, "code_len": _code_length(ctx),
        "interval": _resend_interval_seconds(ctx), "expires_in": _timeout_seconds(ctx), "missing_dependency_hint": "",
    }


def _current_user(ctx):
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
    filters = () if confirmed is None else (DataFilter("confirmed", "eq", bool(confirmed)),)
    page = ctx.data.repository("UserEmailCodeBinding").list(DataQuery(filters=filters, page_size=1))
    return page.records[0] if page.records else None


def _cache_key(user_id, purpose):
    return CacheKey({"user_id": int(user_id), "purpose": purpose})


def _code(payload):
    payload = payload or {}
    if payload.get("code"):
        return str(payload["code"]).strip()
    request_data = payload.get("request_data") or {}
    two_factor = request_data.get("two_factor") if isinstance(request_data, dict) else {}
    if isinstance(two_factor, dict) and two_factor.get("code"):
        return str(two_factor["code"]).strip()
    return str(request_data.get("two_factor_code") or request_data.get("otp_code") or request_data.get("code") or "").strip() if isinstance(request_data, dict) else ""


def _purpose(payload):
    purpose = str((payload or {}).get("purpose") or "operation").strip()
    return purpose if purpose in ALLOWED_PURPOSES else ""


def _two_factor_purpose(payload):
    raw = str((payload or {}).get("purpose") or "operation").strip()
    if raw in {"bind", "new_user_bind"}:
        raw = "two_factor_bind"
    return raw if raw in ALLOWED_PURPOSES else ""


def _content(ctx, code, purpose):
    action = PURPOSE_TEXT.get(purpose, "您正在进行敏感操作")
    return f"【操作验证】验证码：{code}（{_timeout_minutes(ctx)}分钟内有效）。{action}，请勿将验证码告诉他人。"


def _send_auth_email(ctx, user, content):
    result = ctx.messages.send_email({"user_ids": [user["id"]], "title": "需验证您的操作", "content": content})
    if isinstance(result, dict):
        return int(result.get("delivered_count") or 0) > 0
    return int(result.delivered_count or 0) > 0


def _generate_code(ctx):
    digits = "0123456789"
    return "".join(secrets.choice(digits) for _ in range(_code_length(ctx)))


def _code_length(ctx):
    try:
        return max(4, min(16, int(ctx.settings.get("code_length", 8))))
    except (TypeError, ValueError):
        return 8


def _timeout_minutes(ctx):
    try:
        return max(1, min(60, int(ctx.settings.get("timeout_minutes", 5))))
    except (TypeError, ValueError):
        return 5


def _timeout_seconds(ctx):
    return _timeout_minutes(ctx) * 60


def _resend_interval_seconds(ctx):
    try:
        return max(10, min(300, int(ctx.settings.get("resend_interval_seconds", 60))))
    except (TypeError, ValueError):
        return 60


def _challenge_payload(ctx, result):
    return {
        "required": True,
        "sent": bool(result.get("success")),
        "interval": int(result.get("interval") or _resend_interval_seconds(ctx)),
        "expires_in": int(result.get("expires_in") or _timeout_seconds(ctx)),
        "code_len": int(result.get("code_len") or _code_length(ctx)),
    }


def _public_method(user, *, bound):
    return {
        "id": "email", "name": "邮箱验证码", "type": "email_code", "icon": "mdi-email-lock-outline",
        "bound": bool(bound), "challenge_required": True, "email_masked": _mask_email(user["email"]),
    }


def _mask_email(email):
    value = str(email or "").strip()
    if "@" not in value:
        return value
    name, domain = value.split("@", 1)
    masked = name[:1] + "*" if len(name) <= 2 else f"{name[:2]}***{name[-1:]}"
    return f"{masked}@{domain}"


def _fail(code, message):
    return {"success": False, "code": code, "msg": message}
