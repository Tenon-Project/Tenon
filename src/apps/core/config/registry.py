"""配置注册表——注册 Settings 模型中的实际配置字段。"""
from __future__ import annotations

from src.apps.core.config.schema import ConfigFieldSpec


CONFIG_FIELDS: tuple[ConfigFieldSpec, ...] = (
    ConfigFieldSpec(key="base.website_url", value_type="str", default=""),
    ConfigFieldSpec(key="base.website_name", value_type="str", default="Tenon"),
    ConfigFieldSpec(key="security.password_level", value_type="int", default=1),
    ConfigFieldSpec(key="security.force_otp_bind", value_type="bool", default=False),
    ConfigFieldSpec(key="security.auth_code_resend_interval", value_type="int", default=60),
    ConfigFieldSpec(key="security.auth_code_timeout", value_type="int", default=5),
    ConfigFieldSpec(key="security.auth_code_length", value_type="int", default=8),
    ConfigFieldSpec(key="security.login_error_count", value_type="int", default=5),
    ConfigFieldSpec(key="security.login_expiry", value_type="int", default=1),
    ConfigFieldSpec(key="node.timeout", value_type="int", default=16000),
    ConfigFieldSpec(key="node.heartbeat_time", value_type="int", default=3000),
    ConfigFieldSpec(key="node.diagnostic_retention_days", value_type="int", default=7),
    ConfigFieldSpec(key="node.system_log_retention_hours", value_type="int", default=24),
    ConfigFieldSpec(key="node.clock_offset_warning_seconds", value_type="int", default=300),
    ConfigFieldSpec(key="node_usage.upload_data_interval", value_type="int", default=3),
    ConfigFieldSpec(key="node_usage.data_save_interval", value_type="int", default=5),
    ConfigFieldSpec(key="node_usage.data_storage_time", value_type="int", default=180),
    ConfigFieldSpec(key="node_default_alarm_setting.enable", value_type="bool", default=False),
    ConfigFieldSpec(key="node_default_alarm_setting.delay_seconds", value_type="int", default=360),
    ConfigFieldSpec(key="node_default_alarm_setting.interval", value_type="int", default=60),
    ConfigFieldSpec(key="node_default_alarm_setting.cpu__enable", value_type="bool", default=True),
    ConfigFieldSpec(key="node_default_alarm_setting.cpu__threshold", value_type="int", default=80),
    ConfigFieldSpec(key="node_default_alarm_setting.memory__enable", value_type="bool", default=True),
    ConfigFieldSpec(key="node_default_alarm_setting.memory__threshold", value_type="int", default=75),
    ConfigFieldSpec(key="node_default_alarm_setting.network__enable", value_type="bool", default=True),
    ConfigFieldSpec(key="node_default_alarm_setting.network__send_threshold", value_type="int", default=104858074),
    ConfigFieldSpec(key="node_default_alarm_setting.network__receive_threshold", value_type="int", default=104858074),
    ConfigFieldSpec(key="gpu_alert.enable", value_type="bool", default=True),
    ConfigFieldSpec(key="gpu_alert.collect_interval_minutes", value_type="int", default=30),
    ConfigFieldSpec(key="gpu_alert.ecc_uncorrected_enable", value_type="bool", default=True),
    ConfigFieldSpec(key="gpu_alert.ecc_corrected_delta_enable", value_type="bool", default=True),
    ConfigFieldSpec(key="gpu_alert.retired_pages_enable", value_type="bool", default=True),
    ConfigFieldSpec(key="gpu_alert.nvlink_down_enable", value_type="bool", default=True),
    ConfigFieldSpec(key="gpu_alert.throttle_enable", value_type="bool", default=False),
    ConfigFieldSpec(key="gpu_alert.temperature_c", value_type="int", default=85),
    ConfigFieldSpec(key="gpu_alert.notify_cooldown_minutes", value_type="int", default=60),
    ConfigFieldSpec(key="gpu_alert.notify_fallback_enabled", value_type="bool", default=True),
    ConfigFieldSpec(key="message.message_send_type", value_type="list", default=["site", "email"]),
    ConfigFieldSpec(key="message.email_method", value_type="str", default="stp"),
    ConfigFieldSpec(key="message.email_host", value_type="str", default=""),
    ConfigFieldSpec(key="message.email_port", value_type="int", default=8080),
    ConfigFieldSpec(key="message.email_username", value_type="str", default=""),
    ConfigFieldSpec(key="message.email_password", value_type="str", default="", sensitive=True),
    ConfigFieldSpec(key="message.email_ssl", value_type="bool", default=True),
    ConfigFieldSpec(key="message.email_from_address", value_type="str", default=""),
    ConfigFieldSpec(key="message.email_from_name", value_type="str", default=""),
    ConfigFieldSpec(key="terminal_audit.enable", value_type="bool", default=False),
    ConfigFieldSpec(key="terminal_audit.disable_tab_key", value_type="bool", default=True),
    ConfigFieldSpec(key="terminal_audit.warn_command_list", value_type="str", default=""),
    ConfigFieldSpec(key="terminal_audit.danger_command_list", value_type="str", default=""),
    ConfigFieldSpec(key="terminal_audit.disable_command_list", value_type="str", default=""),
    ConfigFieldSpec(key="screen.layout", value_type="str", default=""),
)

SENSITIVE_KEYS: frozenset[str] = frozenset(
    f.key for f in CONFIG_FIELDS if f.sensitive
)

CONFIG_FIELD_MAP: dict[str, ConfigFieldSpec] = {f.key: f for f in CONFIG_FIELDS}


def get_field_spec(key: str) -> ConfigFieldSpec | None:
    """按配置键查找字段规格。

    Args:
        key: 配置键。

    Returns:
        对应的 ConfigFieldSpec；未登记时返回 None。
    """
    return CONFIG_FIELD_MAP.get(key)


def is_sensitive(key: str) -> bool:
    """判断配置键是否标记为敏感（读取/展示需脱敏）。

    Args:
        key: 配置键。

    Returns:
        是否敏感。
    """
    return key in SENSITIVE_KEYS
