"""节点诊断、日志与时间健康设置的有界读取。"""
from __future__ import annotations

from django.apps import apps


def node_setting_int(name: str, *, default: int, minimum: int, maximum: int) -> int:
    try:
        value = int(getattr(apps.get_app_config("setting").get_config().node, name))
    except (AttributeError, TypeError, ValueError):
        return default
    return min(max(value, minimum), maximum)


def diagnostic_retention_days() -> int:
    return node_setting_int("diagnostic_retention_days", default=7, minimum=1, maximum=90)


def system_log_retention_hours() -> int:
    return node_setting_int("system_log_retention_hours", default=24, minimum=1, maximum=168)


def clock_offset_warning_ms() -> int:
    return node_setting_int("clock_offset_warning_seconds", default=300, minimum=10, maximum=3600) * 1000
