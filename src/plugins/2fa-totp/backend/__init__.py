import pyotp

from src.plugin_sdk import CreateRecord, DataFilter, DataQuery, Plugin, UpdateRecord
from src.plugin_sdk.logger import Log
from src.plugin_sdk.services.two_factor import register_adapter, unregister_adapter


plugin = Plugin("2fa-totp")


@plugin.lifecycle("load")
def on_load(ctx):
    register_adapter(_provider_definition(ctx))
    Log.info("TOTP 二次验证插件已加载")


@plugin.lifecycle("unload")
def on_unload(_ctx):
    try:
        unregister_adapter("totp")
    except Exception as exc:
        Log.warning(f"注销 TOTP 二次验证服务商失败: {exc}")


@plugin.plugin_hook("user_state", description="返回指定用户是否已绑定 TOTP。")
def user_state(ctx, payload=None, **_kwargs):
    user_id = _user_id(payload)
    binding = _binding(ctx, confirmed=True)
    return {"bound": bool(user_id and binding), "method": _public_method(bool(user_id and binding))}


@plugin.plugin_hook("bind_start", description="生成 TOTP 密钥和二维码。")
def bind_start(ctx, payload=None, **_kwargs):
    payload = payload or {}
    user_id = _user_id(payload)
    if not user_id:
        return _fail("2FA_USER_REQUIRED", "缺少用户信息")
    secret = pyotp.random_base32()
    binding = _binding(ctx, confirmed=None)
    repository = ctx.data.repository("UserTotpBinding")
    if binding:
        repository.update(binding.key, UpdateRecord({"secret": secret, "confirmed": False}), expected_version=binding.version)
    else:
        repository.create(CreateRecord({"secret": secret, "confirmed": False}), idempotency_key="bind")
    user = payload.get("user") if isinstance(payload.get("user"), dict) else {}
    return {
        "success": True, "method": "totp",
        "qrcode": pyotp.TOTP(secret).provisioning_uri(name=_account_label(user), issuer_name=str(payload.get("site_name") or "Tenon")),
        "secret": secret if bool(ctx.settings.get("expose_secret", False)) else "", "digits": 6, "period": 30,
    }


@plugin.plugin_hook("bind_confirm", description="校验并确认 TOTP 绑定。")
def bind_confirm(ctx, payload=None, **_kwargs):
    code = _code(payload)
    binding = _binding(ctx, confirmed=None)
    if binding is None or not binding.fields.get("secret"):
        return _fail("2FA_BIND_STATE_INVALID", "绑定状态无效，请重新绑定")
    if _verify_secret(ctx, binding.fields["secret"], code):
        ctx.data.repository("UserTotpBinding").update(
            binding.key, UpdateRecord({"confirmed": True}), expected_version=binding.version,
        )
        return {"success": True, "method": "totp"}
    return _fail("INVALID_2FA", "二次验证失败")


@plugin.plugin_hook("verify", description="校验 TOTP 动态口令。")
def verify(ctx, payload=None, **_kwargs):
    code = _code(payload)
    binding = _binding(ctx, confirmed=True)
    if binding is None or not binding.fields.get("secret"):
        return _fail("2FA_NOT_BOUND", "当前用户未绑定 TOTP")
    return {"success": True, "method": "totp"} if _verify_secret(ctx, binding.fields["secret"], code) else _fail("INVALID_2FA", "二次验证失败")


@plugin.plugin_hook("unbind", description="删除当前用户 TOTP 绑定。")
def unbind(ctx, payload=None, **_kwargs):
    if not _user_id(payload):
        return _fail("2FA_USER_REQUIRED", "缺少用户信息")
    binding = _binding(ctx, confirmed=None)
    if binding is not None:
        ctx.data.repository("UserTotpBinding").delete(binding.key, expected_version=binding.version)
    return {"success": True, "method": "totp"}


@plugin.plugin_hook("challenge", description="TOTP 无需主动发送 Challenge。")
def challenge(_ctx, payload=None, **_kwargs):
    return {"success": True, "method": "totp", "challenge_required": False}


def _provider_definition(ctx):
    enabled = bool(ctx.settings.get("enabled", True))
    return {
        "id": "totp", "name": "TOTP 动态口令", "type": "totp", "icon": "mdi-two-factor-authentication",
        "order": 10, "enabled": enabled, "configured": enabled, "plugin_id": "2fa-totp",
        "user_state_hook": "user_state", "verify_hook": "verify", "bind_start_hook": "bind_start",
        "bind_confirm_hook": "bind_confirm", "unbind_hook": "unbind", "challenge_hook": "challenge",
        "default_verifier_style": "totp.code.inline",
        "verifier_styles": [
            {"id": "totp.code.inline", "style": "code_input", "component": "builtin:two-factor-code", "layout": "inline", "title": "TOTP 动态口令", "description": "输入验证器应用中的 6 位动态口令。", "icon": "mdi-numeric", "order": 10, "scopes": ["login", "operation", "unbind"], "input": {"name": "code", "mode": "numeric", "length": 6, "autocomplete": "one-time-code"}, "challenge": {"required": False}, "props": {"offline": True}},
            {"id": "totp.bind.qrcode", "style": "qr_bind", "component": "builtin:two-factor-bind-qrcode", "layout": "dialog", "title": "扫码绑定 TOTP", "description": "展示二维码、手动密钥和确认验证码输入区。", "icon": "mdi-qrcode-scan", "order": 20, "scopes": ["bind"], "input": {"name": "code", "mode": "numeric", "length": 6, "autocomplete": "one-time-code"}, "challenge": {"required": False}, "props": {"qrcode_field": "qrcode", "secret_field": "secret", "secret_optional": True}},
        ],
        "client_config": {"input_mode": "numeric", "code_length": 6, "offline": True},
    }


def _binding(ctx, *, confirmed):
    filters = () if confirmed is None else (DataFilter("confirmed", "eq", bool(confirmed)),)
    page = ctx.data.repository("UserTotpBinding").list(DataQuery(filters=filters, page_size=1))
    return page.records[0] if page.records else None


def _user_id(payload):
    user = (payload or {}).get("user") or {}
    try:
        return int(user.get("id") or 0)
    except (TypeError, ValueError):
        return 0


def _code(payload):
    payload = payload or {}
    if payload.get("code"):
        return str(payload.get("code") or "").strip()
    request_data = payload.get("request_data") or {}
    two_factor = request_data.get("two_factor") if isinstance(request_data, dict) else {}
    if isinstance(two_factor, dict) and two_factor.get("code"):
        return str(two_factor["code"]).strip()
    return str(request_data.get("two_factor_code") or request_data.get("otp_code") or request_data.get("code") or "").strip() if isinstance(request_data, dict) else ""


def _account_label(user):
    username = str(user.get("username") or "").strip()
    real_name = str(user.get("real_name") or "").strip()
    return f"{username}@{real_name}" if username and real_name else username or real_name or "user"


def _verify_secret(ctx, secret, code):
    try:
        return pyotp.TOTP(str(secret)).verify(str(code), valid_window=max(0, min(2, int(ctx.settings.get("valid_window", 1)))))
    except (TypeError, ValueError):
        return False


def _public_method(bound):
    return {"id": "totp", "name": "TOTP 动态口令", "type": "totp", "icon": "mdi-two-factor-authentication", "bound": bool(bound)}


def _fail(code, message):
    return {"success": False, "code": code, "msg": message, "method": "totp"}
