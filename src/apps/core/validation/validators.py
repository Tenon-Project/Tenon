from __future__ import annotations

import re
import uuid
from collections.abc import Mapping
from typing import Iterable

from src.apps.core.validation.errors import ValidationIssue

CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")


def require_mapping(value: object, field: str = "payload") -> list[ValidationIssue]:
    if isinstance(value, Mapping):
        return []
    return [ValidationIssue(code="NOT_OBJECT", message=f"{field} 必须是对象", field=field)]


def reject_unknown_fields(data: Mapping[str, object], allowed: Iterable[str]) -> list[ValidationIssue]:
    allowed_set = set(allowed)
    return [
        ValidationIssue(code="UNKNOWN_FIELD", message=f"不支持的字段: {key}", field=str(key))
        for key in data.keys()
        if key not in allowed_set
    ]


def validate_uuid(value: object, field: str = "uuid") -> list[ValidationIssue]:
    try:
        uuid.UUID(str(value))
        return []
    except (TypeError, ValueError, AttributeError):
        return [ValidationIssue(code="INVALID_UUID", message=f"{field} 不是合法 UUID", field=field)]


def validate_string(value: object, field: str, max_length: int, allow_blank: bool = False) -> list[ValidationIssue]:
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
    if str(value) in set(allowed):
        return []
    return [ValidationIssue(code="INVALID_ENUM", message=f"{field} 不在允许范围内", field=field)]


def validate_int_range(value: object, field: str, minimum: int, maximum: int) -> list[ValidationIssue]:
    if isinstance(value, bool):
        return [ValidationIssue(code="INVALID_INTEGER", message=f"{field} 必须是整数", field=field)]
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return [ValidationIssue(code="INVALID_INTEGER", message=f"{field} 必须是整数", field=field)]
    if parsed < minimum or parsed > maximum:
        return [ValidationIssue(code="OUT_OF_RANGE", message=f"{field} 超出范围", field=field)]
    return []

