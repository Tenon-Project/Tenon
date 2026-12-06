"""
日期时间工具函数 — 共享的时区安全格式化工具
"""
from datetime import datetime, timezone as datetime_timezone

from django.utils.dateparse import parse_datetime
from django.utils import timezone


def ensure_aware_datetime(value: datetime | None) -> datetime | None:
    """将无时区 datetime 解释为默认时区，返回可安全写入 Django 的对象。"""
    if value is None or timezone.is_aware(value):
        return value
    return timezone.make_aware(value, timezone.get_default_timezone())


def parse_datetime_as_aware(value: str | datetime | None) -> datetime | None:
    """解析 ISO 8601 值；无偏移输入按项目默认时区解释。"""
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
    """将 Unix 秒级时间戳转换为 UTC-aware datetime。"""
    return datetime.fromtimestamp(float(value), tz=datetime_timezone.utc)


def datetime_to_unix_milliseconds(value: str | datetime) -> int:
    """将带偏移或默认时区的时间值转换为 Unix 毫秒。"""
    parsed = parse_datetime_as_aware(value)
    if parsed is None:
        raise ValueError(f"无效的 datetime 值: {value!r}")
    return int(parsed.timestamp() * 1000)


def datetime_to_iso8601(value: str | datetime | None) -> str:
    """将 datetime 序列化为保留偏移的 ISO 8601 字符串。"""
    if value is None:
        return ""
    parsed = parse_datetime_as_aware(value)
    return parsed.isoformat() if parsed is not None else str(value)


def safe_datetime_string(value) -> str:
    """将 datetime 安全转换为可读字符串，处理时区感知对象。

    - 空值 / None → ''
    - 时区感知值 → 先转换为本地时区再格式化
    - 时区朴素值 → 直接格式化
    """
    if not value:
        return ''
    if timezone.is_aware(value):
        value = timezone.localtime(value)
    return value.strftime('%Y-%m-%d %H:%M:%S')
