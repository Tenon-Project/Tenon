from __future__ import annotations

from collections.abc import Iterable


def get_settings_values(keys: Iterable[str]) -> dict[str, str]:
    """批量读取设置值。

    Settings 模型保留了历史大写字段名；跨 app 调用方应通过此服务读取，
    避免直接耦合 ORM 字段命名。

    Args:
        keys: 要查询的设置键可迭代对象。

    Returns:
        已命中的设置键到其存储字符串值的映射。
    """
    normalized = [str(key) for key in dict.fromkeys(keys) if str(key or "").strip()]
    if not normalized:
        return {}

    from src.apps.setting.models import Settings

    return {
        row.key: row.value
        for row in Settings.objects.filter(key__in=normalized).only("key", "value")
    }
