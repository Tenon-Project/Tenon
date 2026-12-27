"""
日期时间工具函数 — 共享的时区安全格式化工具
"""
from datetime import datetime, timezone as datetime_timezone

from django.utils.dateparse import parse_datetime
from django.utils import timezone


def ensure_aware_datetime(value: datetime | None) -> datetime | None:
    """将无时区 datetime 解释为默认时区，返回可安全写入 Django 的对象。

    Args:
        value: 待处理的 ``datetime`` 对象或 ``None``。

    Returns:
        带时区信息的 ``datetime`` 对象，或 ``None``。
    """
    if value is None or timezone.is_aware(value):
        return value
    return timezone.make_aware(value, timezone.get_default_timezone())


def parse_datetime_as_aware(value: str | datetime | None) -> datetime | None:
    """解析 ISO 8601 时间值；无偏移输入按项目默认时区解释。

    Args:
        value: ISO 8601 字符串、``datetime`` 对象或 ``None``。

    Returns:
        带时区信息的 ``datetime`` 对象；为空或解析失败时返回 ``None``。
    """
    if value is None:
        return None
    if isinstance(value, datetime):
        parsed = value
    else:
        raw_value = str(value).strip()
        parsed = parse_datetime(raw_value)
        if parsed is None:
            try:
                parsed = datetime.fromisoformat(raw_value)
            except ValueError:
                return None
    return ensure_aware_datetime(parsed)


def datetime_from_unix_timestamp(value: int | float | str) -> datetime:
    """将 Unix 秒级时间戳转换为 UTC 时区感知的 ``datetime``。

    Args:
        value: Unix 秒级时间戳（整数、浮点或数字字符串）。

    Returns:
        对应的 UTC ``datetime`` 对象。
    """
    return datetime.fromtimestamp(float(value), tz=datetime_timezone.utc)


def datetime_to_unix_milliseconds(value: str | datetime) -> int:
    """将带偏移或默认时区的时间值转换为 Unix 毫秒时间戳。

    Args:
        value: ISO 8601 字符串或 ``datetime`` 对象。

    Returns:
        对应的整数 Unix 毫秒时间戳。

    Raises:
        ValueError: ``value`` 无法解析为有效时间时抛出。
    """
    parsed = parse_datetime_as_aware(value)
    if parsed is None:
        raise ValueError(f"无效的 datetime 值: {value!r}")
    return int(parsed.timestamp() * 1000)


def datetime_to_iso8601(value: str | datetime | None) -> str:
    """将时间值序列化为保留时区偏移的 ISO 8601 字符串。

    Args:
        value: 待序列化的字符串、``datetime`` 对象或 ``None``。

    Returns:
        ISO 8601 字符串；为空返回 ``""``，无法解析时回退 ``str(value)``。
    """
    if value is None:
        return ""
    parsed = parse_datetime_as_aware(value)
    return parsed.isoformat() if parsed is not None else str(value)


def safe_datetime_string(value) -> str:
    """将 ``datetime`` 安全格式化为可读时间字符串。

    - 空值或 ``None`` 返回 ``""``；
    - 时区感知值先转换为本地时区再格式化；
    - 无时区值直接格式化。

    Args:
        value: 待格式化的 ``datetime`` 对象或空值。

    Returns:
        ``YYYY-MM-DD HH:MM:SS`` 格式的字符串或空字符串。
    """
    if not value:
        return ''
    if timezone.is_aware(value):
        value = timezone.localtime(value)
    return value.strftime('%Y-%m-%d %H:%M:%S')
