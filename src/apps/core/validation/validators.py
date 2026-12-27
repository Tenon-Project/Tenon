"""通用请求校验器：对象/未知字段/UUID/字符串/枚举/整数范围的基础校验，返回问题列表。"""
from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from typing import Iterable

from src.apps.core.validation.errors import ValidationIssue

CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def require_mapping(value: object, field: str = "payload") -> list[ValidationIssue]:
    """校验值为映射（对象）类型。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误信息）。

    Returns:
        问题列表；合法时为空列表。
    """
    if isinstance(value, Mapping):
        return []
    return [ValidationIssue(code="NOT_OBJECT", message=f"{field} 必须是对象", field=field)]


def reject_unknown_fields(data: Mapping[str, object], allowed: Iterable[str]) -> list[ValidationIssue]:
    """拒绝允许集合之外的未知字段。

    Args:
        data: 待校验的映射。
        allowed: 允许的字段名集合。

    Returns:
        未知字段对应的问题列表；无未知字段时为空列表。
    """
    allowed_set = set(allowed)
    return [
        ValidationIssue(code="UNKNOWN_FIELD", message=f"不支持的字段: {key}", field=str(key))
        for key in data.keys()
        if key not in allowed_set
    ]


def validate_uuid(value: object, field: str = "uuid") -> list[ValidationIssue]:
    """校验值为合法 UUID。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误信息）。

    Returns:
        问题列表；合法时为空列表。
    """
    try:
        uuid.UUID(str(value))
        return []
    except (TypeError, ValueError, AttributeError):
        return [ValidationIssue(code="INVALID_UUID", message=f"{field} 不是合法 UUID", field=field)]


def validate_string(value: object, field: str, max_length: int, allow_blank: bool = False) -> list[ValidationIssue]:
    """校验字符串的类型、空值、长度与控制字符。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误信息）。
        max_length: 最大长度。
        allow_blank: 是否允许空白字符串。

    Returns:
        问题列表；合法时为空列表。
    """
    if not isinstance(value, str):
        return [ValidationIssue(code="INVALID_STRING", message=f"{field} 必须是字符串", field=field)]
    if not allow_blank and not value.strip():
        return [ValidationIssue(code="BLANK_STRING", message=f"{field} 不能为空", field=field)]
    if len(value) > max_length:
        return [ValidationIssue(code="STRING_TOO_LONG", message=f"{field} 超过长度限制", field=field)]
    if CONTROL_CHAR_RE.search(value):
        return [ValidationIssue(code="CONTROL_CHAR", message=f"{field} 包含控制字符", field=field)]
    return []


def validate_enum(value: object, allowed: Iterable[str], field: str) -> list[ValidationIssue]:
    """校验值在允许的枚举范围内。

    Args:
        value: 待校验的值。
        allowed: 允许的取值集合。
        field: 字段名（用于错误信息）。

    Returns:
        问题列表；合法时为空列表。
    """
    if str(value) in set(allowed):
        return []
    return [ValidationIssue(code="INVALID_ENUM", message=f"{field} 不在允许范围内", field=field)]


def validate_int_range(value: object, field: str, minimum: int, maximum: int) -> list[ValidationIssue]:
    """校验值为指定闭区间内的整数（布尔不算整数）。

    Args:
        value: 待校验的值。
        field: 字段名（用于错误信息）。
        minimum: 下界（含）。
        maximum: 上界（含）。

    Returns:
        问题列表；合法时为空列表。
    """
    if isinstance(value, bool):
        return [ValidationIssue(code="INVALID_INTEGER", message=f"{field} 必须是整数", field=field)]
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return [ValidationIssue(code="INVALID_INTEGER", message=f"{field} 必须是整数", field=field)]
    if parsed < minimum or parsed > maximum:
        return [ValidationIssue(code="OUT_OF_RANGE", message=f"{field} 超出范围", field=field)]
    return []

