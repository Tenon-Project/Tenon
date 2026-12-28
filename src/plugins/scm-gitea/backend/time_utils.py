"""插件持久化层时间值的 UTC 归一化工具。"""
from __future__ import annotations

from datetime import datetime, timezone


def coerce_persisted_utc_datetime(value: object, *, field: str) -> datetime:
    """将插件持久化层的时间值恢复为 UTC-aware datetime。

    当前 SQLite 路径沿用项目的 UTC-naive 持久化约定；因此无偏移 datetime
    与无偏移 ISO 字符串都按 UTC 解释，而不是按本地时区重解释。

    Args:
        value: 持久化的时间值，可为 datetime 或 ISO 字符串。
        field: 字段名称，用于错误信息。

    Returns:
        带 UTC 时区的 datetime 对象。

    Raises:
        ValueError: 值为空、无法解析为 datetime 时抛出。
    """
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError(f"{field} must be a datetime")
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        try:
            parsed = datetime.fromisoformat(text)
        except ValueError as exc:
            raise ValueError(f"{field} must be a datetime") from exc
    else:
        raise ValueError(f"{field} must be a datetime")
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


__all__ = ["coerce_persisted_utc_datetime"]
