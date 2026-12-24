"""Guard 运行期设置读写。

只接受显式白名单键，写入前按声明类型归一化；预设切换仍走
``approval.service.apply_preset`` 以保留二次验证与审计。
"""
from __future__ import annotations

import json
from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.config import DEFAULTS, get_preset
from src.util.logger import Log

#: 设置页可写的 Guard 运行期键。
EDITABLE_KEYS: tuple[str, ...] = (
    "guard.personal_approval_force_mfa",
    "guard.receipt_ttl_seconds",
    "guard.challenge_ttl_seconds",
    "guard.offline_ticket_ttl_seconds",
    "guard.cooldown_default_seconds",
    "guard.agent_risk_bump",
    "guard.grant_suggest_threshold",
    "guard.nudge_interval_minutes",
    "guard.daily_digest_time",
    "guard.approval_backend",
    "guard.approval_backend_by_kind",
    "guard.shell.danger_command_mode",
    "guard.shell.ai_enabled",
    "guard.shell.ai_connector",
    "guard.shell.ai_model",
    "guard.shell.ai_threshold",
    "guard.shell.ai_timeout_s",
)

_SHELL_MODES = frozenset({"off", "warn", "block", "ai"})


@dataclass(frozen=True)
class RuntimeSettingSpec:
    """单个可写设置的类型与范围。"""

    kind: str
    minimum: float | None = None
    maximum: float | None = None
    choices: tuple[str, ...] = ()


SPECS: dict[str, RuntimeSettingSpec] = {
    "guard.personal_approval_force_mfa": RuntimeSettingSpec("bool"),
    "guard.receipt_ttl_seconds": RuntimeSettingSpec("int", 30, 900),
    "guard.challenge_ttl_seconds": RuntimeSettingSpec("int", 60, 3600),
    "guard.offline_ticket_ttl_seconds": RuntimeSettingSpec("int", 300, 3600),
    "guard.cooldown_default_seconds": RuntimeSettingSpec("int", 0, 300),
    "guard.agent_risk_bump": RuntimeSettingSpec("bool"),
    "guard.grant_suggest_threshold": RuntimeSettingSpec("int", 2, 20),
    "guard.nudge_interval_minutes": RuntimeSettingSpec("int", 5, 1440),
    "guard.daily_digest_time": RuntimeSettingSpec("time"),
    "guard.approval_backend": RuntimeSettingSpec("str", 0, 64),
    "guard.approval_backend_by_kind": RuntimeSettingSpec("json_map"),
    "guard.shell.danger_command_mode": RuntimeSettingSpec("str", choices=tuple(_SHELL_MODES)),
    "guard.shell.ai_enabled": RuntimeSettingSpec("bool"),
    "guard.shell.ai_connector": RuntimeSettingSpec("str", 0, 128),
    "guard.shell.ai_model": RuntimeSettingSpec("str", 0, 128),
    "guard.shell.ai_threshold": RuntimeSettingSpec("float", 0.0, 1.0),
    "guard.shell.ai_timeout_s": RuntimeSettingSpec("int", 1, 30),
}


def _normalize(key: str, value: object) -> str:
    """按声明类型校验并转成 Settings.value 字符串。"""
    spec = SPECS[key]
    if spec.kind == "bool":
        if not isinstance(value, bool):
            raise ValueError(f"{key} 必须是布尔值")
        return "true" if value else "false"
    if spec.kind == "int":
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"{key} 必须是整数")
        if spec.minimum is not None and value < spec.minimum:
            raise ValueError(f"{key} 不能小于 {int(spec.minimum)}")
        if spec.maximum is not None and value > spec.maximum:
            raise ValueError(f"{key} 不能大于 {int(spec.maximum)}")
        return str(value)
    if spec.kind == "float":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"{key} 必须是数字")
        number = float(value)
        if spec.minimum is not None and number < spec.minimum:
            raise ValueError(f"{key} 不能小于 {spec.minimum}")
        if spec.maximum is not None and number > spec.maximum:
            raise ValueError(f"{key} 不能大于 {spec.maximum}")
        return str(number)
    if spec.kind == "time":
        text = str(value or "").strip()
        parts = text.split(":")
        if len(parts) != 2 or not all(part.isdigit() for part in parts):
            raise ValueError(f"{key} 必须是 HH:MM")
        hour, minute = int(parts[0]), int(parts[1])
        if hour > 23 or minute > 59:
            raise ValueError(f"{key} 必须是合法时间")
        return f"{hour:02d}:{minute:02d}"
    if spec.kind == "json_map":
        if not isinstance(value, Mapping):
            raise ValueError(f"{key} 必须是对象")
        encoded = json.dumps(dict(value), ensure_ascii=False, sort_keys=True)
        if len(encoded) > 4000:
            raise ValueError(f"{key} 内容过长")
        return encoded
    text = str(value or "").strip()
    if spec.choices and text not in spec.choices:
        raise ValueError(f"{key} 取值非法")
    if spec.maximum is not None and len(text) > int(spec.maximum):
        raise ValueError(f"{key} 过长")
    return text


def load_runtime_settings() -> dict[str, object]:
    """读取全部可编辑设置当前值（未配置时返回默认值）。"""
    from src.apps.setting.services.settings_reader import get_settings_values

    raw = get_settings_values(EDITABLE_KEYS)
    result: dict[str, object] = {"preset": get_preset()}
    for key in EDITABLE_KEYS:
        value = raw.get(key)
        if value is None:
            result[key] = DEFAULTS.get(key)
            continue
        spec = SPECS[key]
        try:
            if spec.kind == "bool":
                text = str(value).strip().lower()
                if key == "guard.personal_approval_force_mfa":
                    result[key] = text not in {"0", "false", "no", "off"}
                else:
                    result[key] = text in {"1", "true", "yes", "on"}
            elif spec.kind == "int":
                result[key] = int(value)
            elif spec.kind == "float":
                result[key] = float(value)
            elif spec.kind == "json_map":
                parsed = json.loads(str(value))
                result[key] = parsed if isinstance(parsed, dict) else {}
            else:
                result[key] = str(value)
        except (TypeError, ValueError):
            result[key] = DEFAULTS.get(key)
    return result


def save_runtime_settings(
    values: Mapping[str, object],
    *,
    user_id: int,
) -> dict[str, object]:
    """校验并保存一组设置，返回最新值。"""
    from django.db import transaction

    from src.apps.setting.models import Settings

    unknown = set(values) - set(EDITABLE_KEYS)
    if unknown:
        raise ValueError(f"不允许修改的设置: {', '.join(sorted(unknown))}")
    normalized = {key: _normalize(key, value) for key, value in values.items()}
    with transaction.atomic():
        for key, value in normalized.items():
            Settings.objects.update_or_create(
                key=key,
                defaults={"value": value, "lastModifiedUser_id": user_id},
            )
    try:
        from src.apps.core.guard.approval.service import _audit

        _audit("guard.settings.change", user_id, {"keys": sorted(normalized)})
    except Exception as exc:
        Log.warning(f"Guard 设置变更审计写入失败: {exc}")
    return load_runtime_settings()
