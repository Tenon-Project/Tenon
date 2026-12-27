"""Guard 配置读取。

所有键统一落在现有 Settings 系统（``guard.*``），未配置时使用方案约定的
默认值。读取失败按默认值处理，但类型转换错误会记录告警，避免配置静默失效。
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from typing import TypeAlias

from src.apps.setting.services.settings_reader import get_settings_values
from src.util.logger import Log

SettingValue: TypeAlias = str | int | float | bool | dict[str, object]

DEFAULT_PRESET = "personal"
VALID_PRESETS = frozenset({"personal", "small_team", "standard", "strict"})

DEFAULTS: dict[str, SettingValue] = {
    "guard.preset": DEFAULT_PRESET,
    "guard.personal_approval_force_mfa": False,
    "guard.receipt_ttl_seconds": 120,
    "guard.challenge_ttl_seconds": 600,
    "guard.offline_ticket_ttl_seconds": 900,
    "guard.cooldown_default_seconds": 10,
    "guard.agent_risk_bump": False,
    "guard.grant_suggest_threshold": 3,
    "guard.approval_backend": "builtin",
    "guard.approval_backend_by_kind": {},
    "guard.nudge_interval_minutes": 30,
    "guard.daily_digest_time": "09:00",
    "guard.im_callback_secret": "",
    "guard.im_callback_skew_seconds": 300,
    "guard.shell.danger_command_mode": "off",
    "guard.shell.ai_enabled": False,
    "guard.shell.ai_connector": "",
    "guard.shell.ai_model": "",
    "guard.shell.ai_threshold": 0.6,
    "guard.shell.ai_timeout_s": 8,
}

_LEGACY_PRESET_MAP = {
    "solo_owner": "personal",
    "small_team": "small_team",
    "standard": "standard",
}


def _read_raw() -> dict[str, str]:
    """批量读取 Guard 设置原始值。"""
    try:
        return get_settings_values(DEFAULTS.keys())
    except Exception as exc:
        Log.warning(f"读取 Guard 设置失败，使用默认值: {exc}")
        return {}


def _parse_bool(value: str, default: bool) -> bool:
    """把原始字符串解析为布尔；无法识别时返回默认值。"""
    text = str(value or "").strip().lower()
    if text in {"true", "1", "yes", "on"}:
        return True
    if text in {"false", "0", "no", "off"}:
        return False
    return default


def _parse_int(value: str, default: int, minimum: int, maximum: int) -> int:
    """把原始字符串解析为整数并夹逼到 [minimum, maximum]；解析失败返回默认值。"""
    try:
        parsed = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def _parse_float(value: str, default: float, minimum: float, maximum: float) -> float:
    """把原始字符串解析为浮点数并夹逼到 [minimum, maximum]；解析失败返回默认值。"""
    try:
        parsed = float(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(minimum, min(maximum, parsed))


def _parse_json_map(value: str, default: Mapping[str, object]) -> dict[str, object]:
    """把原始字符串解析为字典（先按 JSON，失败再按 Python 字面量）；失败或非字典时返回默认值副本。"""
    text = str(value or "").strip()
    parsed: object = None
    try:
        parsed = json.loads(text)
    except (TypeError, ValueError):
        try:
            import ast

            parsed = ast.literal_eval(text)
        except (ValueError, SyntaxError):
            return dict(default)
    if not isinstance(parsed, dict):
        return dict(default)
    return {str(key): item for key, item in parsed.items()}


def get_guard_setting(key: str) -> SettingValue:
    """读取单个 Guard 配置，按默认值类型转换。"""
    if key not in DEFAULTS:
        raise KeyError(f"未声明的 Guard 设置键: {key}")
    default = DEFAULTS[key]
    raw = _read_raw().get(key)
    if raw is None:
        if key == "guard.preset":
            return _legacy_preset()
        return default
    if isinstance(default, bool):
        return _parse_bool(raw, default)
    if isinstance(default, int):
        ranges = {
            "guard.receipt_ttl_seconds": (30, 900),
            "guard.challenge_ttl_seconds": (60, 3600),
            "guard.offline_ticket_ttl_seconds": (300, 3600),
            "guard.cooldown_default_seconds": (0, 300),
            "guard.grant_suggest_threshold": (2, 20),
            "guard.nudge_interval_minutes": (5, 1440),
        }
        minimum, maximum = ranges.get(key, (0, 2**31 - 1))
        return _parse_int(raw, default, minimum, maximum)
    if isinstance(default, float):
        return _parse_float(raw, default, 0.0, 1.0)
    if isinstance(default, dict):
        return _parse_json_map(raw, default)
    return str(raw)


def get_preset() -> str:
    """返回当前审批预设。"""
    value = str(get_guard_setting("guard.preset") or DEFAULT_PRESET).strip()
    if value not in VALID_PRESETS:
        raise ValueError(f"未知 Guard 预设: {value}")
    return value


def personal_approval_password_allowed() -> bool:
    """仅当存储设置允许个人审批密码 step-up 时才放行，否则 fail-closed。

    Returns:
        预设个人模式且未强制 MFA/OTP 绑定时为 True；读取失败一律 False。
    """
    try:
        raw = get_settings_values((
            "guard.preset", "approval.operating_mode", "guard.personal_approval_force_mfa",
            "security.force_otp_bind",
        ))
        preset = raw.get("guard.preset")
        if preset is None:
            legacy = raw.get("approval.operating_mode", "").strip()
            preset = _LEGACY_PRESET_MAP.get(legacy, legacy or DEFAULT_PRESET)
        if preset.strip() != "personal":
            return False
        off_values = {"false", "0", "no", "off"}
        return all(raw.get(key, "false").strip().lower() in off_values for key in (
            "guard.personal_approval_force_mfa", "security.force_otp_bind",
        ))
    except Exception:
        return False


def get_receipt_ttl_seconds() -> int:
    """交互式回执有效期。"""
    return int(get_guard_setting("guard.receipt_ttl_seconds"))


def get_challenge_ttl_seconds() -> int:
    """交互式挑战有效期。"""
    return int(get_guard_setting("guard.challenge_ttl_seconds"))


def get_cooldown_default_seconds() -> int:
    """默认冷静期。"""
    return int(get_guard_setting("guard.cooldown_default_seconds"))


def get_agent_risk_bump() -> bool:
    """Agent/MCP 发起时是否自动抬高一级风险。"""
    return bool(get_guard_setting("guard.agent_risk_bump"))


def get_agent_risk_bump_override() -> bool | None:
    """返回管理员对 Agent 风险上调的显式配置；未配置时为 None。"""
    raw = _read_raw().get("guard.agent_risk_bump")
    if raw is None:
        return None
    return _parse_bool(raw, False)


def get_grant_suggest_threshold() -> int:
    """预授权建议阈值。"""
    return int(get_guard_setting("guard.grant_suggest_threshold"))


def get_approval_backend() -> str:
    """默认团队审批后端。"""
    return str(get_guard_setting("guard.approval_backend") or "builtin").strip()


def get_approval_backend_for_kind(kind_id: str) -> str:
    """按类型返回审批后端，未配置时回落到全局后端。"""
    mapping = get_guard_setting("guard.approval_backend_by_kind")
    if isinstance(mapping, dict):
        value = str(mapping.get(kind_id) or "").strip()
        if value:
            return value
    return get_approval_backend()


def get_offline_ticket_ttl_seconds() -> int:
    """离线确认票据有效期。"""
    return int(get_guard_setting("guard.offline_ticket_ttl_seconds"))


def get_nudge_interval_minutes() -> int:
    """催办最小间隔。"""
    return int(get_guard_setting("guard.nudge_interval_minutes"))


def get_daily_digest_time() -> str:
    """每日摘要时间，格式 HH:MM。"""
    return str(get_guard_setting("guard.daily_digest_time") or "09:00")


def get_im_callback_secret() -> str:
    """IM 审批回调共享密钥；为空表示未启用。"""
    return str(get_guard_setting("guard.im_callback_secret") or "")


def get_im_callback_skew_seconds() -> int:
    """IM 回调允许的时间偏差秒数。"""
    return int(get_guard_setting("guard.im_callback_skew_seconds"))


def get_shell_mode() -> str:
    """shell 评估器模式：off/warn/block/ai。

    显式配置了 ``guard.shell.danger_command_mode`` 时以它为准；未配置时回退
    旧 ``terminal_audit.danger_command_mode``，保证升级后既有危险命令策略
    不会因为新键默认值而静默失效。
    """
    raw_guard = get_settings_values(("guard.shell.danger_command_mode",)).get(
        "guard.shell.danger_command_mode"
    )
    legacy = get_settings_values(("terminal_audit.danger_command_mode",)).get(
        "terminal_audit.danger_command_mode"
    )
    mode = str(raw_guard or legacy or "off").strip()
    return mode if mode in {"off", "warn", "block", "ai"} else "off"


def _legacy_preset() -> str:
    """未显式配置 ``guard.preset`` 时按旧 operating_mode 映射。"""
    try:
        legacy = get_settings_values(("approval.operating_mode",)).get("approval.operating_mode", "")
    except Exception:
        legacy = ""
    value = str(legacy or "").strip()
    if value in _LEGACY_PRESET_MAP:
        return _LEGACY_PRESET_MAP[value]
    if value in VALID_PRESETS:
        return value
    return DEFAULT_PRESET
