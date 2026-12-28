"""TOTP 动态口令二次验证插件后端。

以 pyotp 生成密钥并校验动态口令；用户绑定关系落在插件私有仓储
``UserTotpBinding``。生命周期钩子负责向宿主二次验证注册中心注册与注销
本服务商，其余钩子实现绑定发起、绑定确认、口令校验与解绑流程。
"""
import pyotp

from src.plugin_sdk import CreateRecord, DataFilter, DataQuery, Plugin, UpdateRecord
from src.plugin_sdk.logger import Log
from src.plugin_sdk.services.two_factor import register_adapter, unregister_adapter


plugin = Plugin("2fa-totp")


@plugin.lifecycle("load")
def on_load(ctx):
    """插件加载时向宿主注册 TOTP 二次验证服务商。

    Args:
        ctx: 插件宿主上下文，提供设置读取与服务商注册能力。
    """
    register_adapter(_provider_definition(ctx))
    Log.info("TOTP 二次验证插件已加载")


@plugin.lifecycle("unload")
def on_unload(_ctx):
    """插件卸载时注销 TOTP 服务商；注销失败仅告警不阻断卸载。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
    """
    try:
        unregister_adapter("totp")
    except Exception as exc:
        Log.warning(f"注销 TOTP 二次验证服务商失败: {exc}")


@plugin.plugin_hook("user_state", description="返回指定用户是否已绑定 TOTP。")
def user_state(ctx, payload=None, **_kwargs):
    """查询指定用户的 TOTP 绑定状态。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含 ``user`` 摘要。

    Returns:
        dict: 含 ``bound``（是否已绑定）与 ``method``（服务商公开信息）。
    """
    user_id = _user_id(payload)
    binding = _binding(ctx, confirmed=True)
    return {"bound": bool(user_id and binding), "method": _public_method(bool(user_id and binding))}


@plugin.plugin_hook("bind_start", description="生成 TOTP 密钥和二维码。")
def bind_start(ctx, payload=None, **_kwargs):
    """生成新的 TOTP 密钥并写入未确认的绑定记录。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含 ``user`` 摘要，可选 ``site_name``。

    Returns:
        dict: 成功时含二维码、密钥（按设置决定是否回显）、位数与周期；
        缺少用户信息时返回失败信封。
    """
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
    """校验动态口令并把未确认的绑定记录置为已确认。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含用户提交的 6 位动态口令。

    Returns:
        dict: 成功时标记 ``method``；绑定状态无效或口令错误时返回失败信封。
    """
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
    """校验当前用户已确认绑定上的动态口令。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含用户提交的 6 位动态口令。

    Returns:
        dict: 校验通过标记 ``method``；未绑定或口令错误时返回失败信封。
    """
    code = _code(payload)
    binding = _binding(ctx, confirmed=True)
    if binding is None or not binding.fields.get("secret"):
        return _fail("2FA_NOT_BOUND", "当前用户未绑定 TOTP")
    return {"success": True, "method": "totp"} if _verify_secret(ctx, binding.fields["secret"], code) else _fail("INVALID_2FA", "二次验证失败")


@plugin.plugin_hook("unbind", description="删除当前用户 TOTP 绑定。")
def unbind(ctx, payload=None, **_kwargs):
    """删除当前用户的 TOTP 绑定记录。

    Args:
        ctx: 插件宿主上下文。
        payload: 钩子载荷，需含 ``user`` 摘要。

    Returns:
        dict: 成功时标记 ``method``；缺少用户信息时返回失败信封。
    """
    if not _user_id(payload):
        return _fail("2FA_USER_REQUIRED", "缺少用户信息")
    binding = _binding(ctx, confirmed=None)
    if binding is not None:
        ctx.data.repository("UserTotpBinding").delete(binding.key, expected_version=binding.version)
    return {"success": True, "method": "totp"}


@plugin.plugin_hook("challenge", description="TOTP 无需主动发送 Challenge。")
def challenge(_ctx, payload=None, **_kwargs):
    """TOTP 不需要预发送验证码，直接声明无需 challenge。

    Args:
        _ctx: 插件宿主上下文，本钩子未使用。
        payload: 钩子载荷，本钩子未使用。

    Returns:
        dict: 固定标记 ``challenge_required`` 为 False。
    """
    return {"success": True, "method": "totp", "challenge_required": False}


def _provider_definition(ctx):
    """组装注册到宿主二次验证中心的服务商定义与校验器样式。

    Args:
        ctx: 插件宿主上下文，用于读取启用开关等设置。

    Returns:
        dict: 服务商定义，含钩子名、校验器样式与客户端配置。
    """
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
    """读取当前用户的 TOTP 绑定记录。

    Args:
        ctx: 插件宿主上下文。
        confirmed: True 只取已确认绑定，False 只取未确认绑定，None 不做过滤。

    Returns:
        绑定记录；不存在时返回 None。
    """
    filters = () if confirmed is None else (DataFilter("confirmed", "eq", bool(confirmed)),)
    page = ctx.data.repository("UserTotpBinding").list(DataQuery(filters=filters, page_size=1))
    return page.records[0] if page.records else None


def _user_id(payload):
    """从钩子载荷中解析用户主键，缺失或非法时返回 0。

    Args:
        payload: 钩子载荷。

    Returns:
        用户主键整数；无法解析时为 0。
    """
    user = (payload or {}).get("user") or {}
    try:
        return int(user.get("id") or 0)
    except (TypeError, ValueError):
        return 0


def _code(payload):
    """从多种载荷形态中提取用户提交的动态口令。

    Args:
        payload: 钩子载荷，口令可能位于顶层 ``code``、``request_data.two_factor``
            或 ``request_data`` 的多个别名字段。

    Returns:
        去除首尾空白的口令字符串；均缺失时返回空串。
    """
    payload = payload or {}
    if payload.get("code"):
        return str(payload.get("code") or "").strip()
    request_data = payload.get("request_data") or {}
    two_factor = request_data.get("two_factor") if isinstance(request_data, dict) else {}
    if isinstance(two_factor, dict) and two_factor.get("code"):
        return str(two_factor["code"]).strip()
    return str(request_data.get("two_factor_code") or request_data.get("otp_code") or request_data.get("code") or "").strip() if isinstance(request_data, dict) else ""


def _account_label(user):
    """组装二维码的账户标签，优先使用「用户名@真实姓名」形态。

    Args:
        user: 用户摘要字典。

    Returns:
        账户标签字符串；全部缺失时回落到 ``user``。
    """
    username = str(user.get("username") or "").strip()
    real_name = str(user.get("real_name") or "").strip()
    return f"{username}@{real_name}" if username and real_name else username or real_name or "user"


def _verify_secret(ctx, secret, code):
    """按设置的时间窗校验动态口令。

    Args:
        ctx: 插件宿主上下文，用于读取 ``valid_window`` 设置。
        secret: Base32 编码的 TOTP 密钥。
        code: 用户提交的动态口令。

    Returns:
        校验通过返回 True；密钥或口令类型非法时返回 False。
    """
    try:
        return pyotp.TOTP(str(secret)).verify(str(code), valid_window=max(0, min(2, int(ctx.settings.get("valid_window", 1)))))
    except (TypeError, ValueError):
        return False


def _public_method(bound):
    """构造可对外暴露的服务商摘要（不含密钥等敏感信息）。

    Args:
        bound: 当前用户是否已绑定。

    Returns:
        服务商公开信息字典。
    """
    return {"id": "totp", "name": "TOTP 动态口令", "type": "totp", "icon": "mdi-two-factor-authentication", "bound": bool(bound)}


def _fail(code, message):
    """构造统一的失败信封。

    Args:
        code: 机器可读的错误码。
        message: 面向用户的错误文案。

    Returns:
        含 ``success``/``code``/``msg``/``method`` 的字典。
    """
    return {"success": False, "code": code, "msg": message, "method": "totp"}
