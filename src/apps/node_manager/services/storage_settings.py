"""存储与磁盘治理设置的有界读取。

所有设置项都在 ``setting`` 的声明式配置组里，读取时逐项夹取到合法范围，
避免数据库里的异常值把调度周期或保留策略带到不可控区间。
"""
from __future__ import annotations

from django.apps import apps


def _config():
    """取设置实体；配置未初始化时返回 None。"""
    try:
        return apps.get_app_config("setting").get_config()
    except (LookupError, AttributeError):
        return None


def _int_from(section, name: str, *, default: int, minimum: int, maximum: int) -> int:
    """从配置段读取有界整数。"""
    try:
        value = int(getattr(section, name))
    except (AttributeError, TypeError, ValueError):
        return default
    return min(max(value, minimum), maximum)


def _str_from(section, name: str, *, default: str) -> str:
    """从配置段读取字符串。"""
    try:
        value = str(getattr(section, name) or "").strip()
    except (AttributeError, TypeError, ValueError):
        return default
    return value or default


def _bool_from(section, name: str, *, default: bool) -> bool:
    """从配置段读取布尔。"""
    try:
        return bool(getattr(section, name))
    except (AttributeError, TypeError, ValueError):
        return default


def storage_settings() -> dict[str, object]:
    """返回存储治理设置快照。

    ``object_local_root`` 缺省为空串：空值表示"未在界面配置"，调用方据此
    回退到环境变量。若这里直接给默认路径，``S3_LOCAL_ROOT`` 会被永久忽略。
    """
    config = _config()
    section = getattr(config, "storage", None) if config is not None else None
    if section is None:
        return {
            "data_root_default": "data/plugin_runtime",
            "node_quota_gb": 0,
            "workload_ttl_hours": 168,
            "cache_ttl_hours": 24,
            "retained_ttl_days": 30,
            "gc_interval_minutes": 30,
            "min_free_percent": 10,
            "docker_prune_enabled": False,
            "docker_prune_threshold_percent": 80,
            "docker_builder_cache_gb": 20,
            "object_local_root": "",
            "health_collect_interval_minutes": 10,
            "health_retention_days": 90,
            "enable_read": True,
        }
    disk_section = getattr(config, "disk_management", None)
    return {
        "data_root_default": _str_from(section, "data_root_default", default="data/plugin_runtime"),
        "node_quota_gb": _int_from(section, "node_quota_gb", default=0, minimum=0, maximum=4096),
        "workload_ttl_hours": _int_from(section, "workload_ttl_hours", default=168, minimum=1, maximum=720),
        "cache_ttl_hours": _int_from(section, "cache_ttl_hours", default=24, minimum=1, maximum=240),
        "retained_ttl_days": _int_from(section, "retained_ttl_days", default=30, minimum=1, maximum=365),
        "gc_interval_minutes": _int_from(section, "gc_interval_minutes", default=30, minimum=5, maximum=1440),
        "min_free_percent": _int_from(section, "min_free_percent", default=10, minimum=1, maximum=50),
        "docker_prune_enabled": _bool_from(section, "docker_prune_enabled", default=False),
        "docker_prune_threshold_percent": _int_from(
            section, "docker_prune_threshold_percent", default=80, minimum=50, maximum=95,
        ),
        "docker_builder_cache_gb": _int_from(section, "docker_builder_cache_gb", default=20, minimum=0, maximum=500),
        # 空串表示未配置，交由调用方回退到环境变量。
        "object_local_root": _optional_str_from(section, "object_local_root"),
        "health_collect_interval_minutes": _int_from(
            disk_section, "health_collect_interval_minutes", default=10, minimum=1, maximum=1440,
        ) if disk_section is not None else 10,
        "health_retention_days": _int_from(
            disk_section, "health_retention_days", default=90, minimum=7, maximum=365,
        ) if disk_section is not None else 90,
        "enable_read": _bool_from(disk_section, "enable_read", default=True) if disk_section is not None else True,
    }


def _optional_str_from(section, name: str) -> str:
    """读取可空字符串；未设置或与默认值相同时返回空串表示"未配置"。"""
    try:
        value = str(getattr(section, name) or "").strip()
    except (AttributeError, TypeError, ValueError):
        return ""
    return value


def disk_management_flags() -> dict[str, bool]:
    """返回磁盘管理的三个总开关。"""
    config = _config()
    section = getattr(config, "disk_management", None) if config is not None else None
    if section is None:
        return {"enable_read": True, "enable_mutation": False, "enable_destructive": False, "require_otp": True}
    return {
        "enable_read": _bool_from(section, "enable_read", default=True),
        "enable_mutation": _bool_from(section, "enable_mutation", default=False),
        "enable_destructive": _bool_from(section, "enable_destructive", default=False),
        "require_otp": _bool_from(section, "destructive_require_otp", default=True),
    }
