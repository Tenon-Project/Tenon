"""Tenon 插件的纯校验辅助函数。"""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterable, Mapping
from dataclasses import dataclass


CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")

# 跨插件调用 payload 大小限制
MAX_CALL_ARGS = 8
MAX_KWARGS_SERIALIZED_BYTES = 32768


@dataclass(frozen=True)
class ValidationIssue:
    """单条校验问题：错误码、消息与字段名。"""

    code: str
    message: str
    field: str = ""


class ValidationFailed(ValueError):
    """校验失败异常：聚合全部问题并拼接为异常消息。"""

    def __init__(self, issues: list[ValidationIssue]):
        """记录问题列表并构造聚合异常消息。"""
        self.issues = list(issues)
        super().__init__("; ".join(issue.message for issue in self.issues))


def require_mapping(value: object, field: str = "payload") -> list[ValidationIssue]:
    """校验值为映射对象。

    Args:
        value: 待校验值。
        field: 用于错误信息的字段名。

    Returns:
        问题列表；值合法时为空。
    """
    if isinstance(value, Mapping):
        return []
    return [ValidationIssue(code="NOT_OBJECT", message=f"{field} 必须是对象", field=field)]


def require_fields(data: Mapping[str, object], required: Iterable[str]) -> list[ValidationIssue]:
    """校验必需字段存在且非空。

    Args:
        data: 待校验映射。
        required: 必需字段名集合。

    Returns:
        问题列表；全部满足时为空。
    """
    issues: list[ValidationIssue] = []
    for field in required:
        key = str(field)
        if key not in data or data.get(key) in (None, ""):
            issues.append(ValidationIssue(code="MISSING_FIELD", message=f"缺少字段: {key}", field=key))
    return issues


def reject_unknown_fields(data: Mapping[str, object], allowed: Iterable[str]) -> list[ValidationIssue]:
    """拒绝允许集合之外的未知字段。

    Args:
        data: 待校验映射。
        allowed: 允许的字段名集合。

    Returns:
        问题列表；无未知字段时为空。
    """
    allowed_set = {str(item) for item in allowed}
    return [
        ValidationIssue(code="UNKNOWN_FIELD", message=f"不支持的字段: {key}", field=str(key))
        for key in data.keys()
        if str(key) not in allowed_set
    ]


def validate_uuid(value: object, field: str = "uuid") -> list[ValidationIssue]:
    """校验值为合法 UUID。

    Args:
        value: 待校验值。
        field: 用于错误信息的字段名。

    Returns:
        问题列表；合法时为空。
    """
    try:
        uuid.UUID(str(value))
        return []
    except (TypeError, ValueError, AttributeError):
        return [ValidationIssue(code="INVALID_UUID", message=f"{field} 不是合法 UUID", field=field)]


def validate_string(value: object, field: str, max_length: int, allow_blank: bool = False) -> list[ValidationIssue]:
    """校验字符串类型、非空、长度上限与控制字符。

    Args:
        value: 待校验值。
        field: 用于错误信息的字段名。
        max_length: 最大允许长度。
        allow_blank: 是否允许空白字符串。

    Returns:
        问题列表；合法时为空。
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
        value: 待校验值。
        allowed: 允许的枚举值集合。
        field: 用于错误信息的字段名。

    Returns:
        问题列表；合法时为空。
    """
    if str(value) in {str(item) for item in allowed}:
        return []
    return [ValidationIssue(code="INVALID_ENUM", message=f"{field} 不在允许范围内", field=field)]


def validate_int_range(value: object, field: str, minimum: int, maximum: int) -> list[ValidationIssue]:
    """校验值为整数且处于闭区间 [minimum, maximum] 内。

    Args:
        value: 待校验值。
        field: 用于错误信息的字段名。
        minimum: 允许的最小值。
        maximum: 允许的最大值。

    Returns:
        问题列表；合法时为空。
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


def validate_payload_size(
    args: tuple,
    kwargs: dict,
    max_args: int = MAX_CALL_ARGS,
    max_kwargs_size: int = MAX_KWARGS_SERIALIZED_BYTES,
) -> list[ValidationIssue]:
    """校验跨插件调用的 payload 大小。

    限制位置参数数量和 kwargs 序列化后的总字节数。

    Args:
        args: 位置参数元组。
        kwargs: 关键字参数字典。
        max_args: 位置参数数量上限。
        max_kwargs_size: kwargs 序列化后的字节数上限。

    Returns:
        问题列表；未超限时为空。
    """
    issues: list[ValidationIssue] = []
    if len(args) > max_args:
        issues.append(ValidationIssue(
            code="TOO_MANY_ARGS",
            message=f"位置参数数量 {len(args)} 超过限制 {max_args}",
        ))
    if kwargs:
        try:
            serialized = json.dumps(kwargs, ensure_ascii=False, default=str)
            if len(serialized.encode("utf-8")) > max_kwargs_size:
                issues.append(ValidationIssue(
                    code="KWARGS_TOO_LARGE",
                    message=f"关键字参数序列化后超过 {max_kwargs_size} 字节",
                ))
        except (TypeError, ValueError, OverflowError):
            issues.append(ValidationIssue(
                code="KWARGS_NOT_SERIALIZABLE",
                message="关键字参数包含不可序列化的值",
            ))
    return issues


def validate_serializable(value: object, field: str = "payload") -> list[ValidationIssue]:
    """校验值只含 JSON 可序列化类型。

    允许 str/int/float/bool/None/list/dict，拒绝 callable、文件句柄等类型。

    Args:
        value: 待校验值。
        field: 用于错误信息的字段名（递归时附加下标或键名）。

    Returns:
        问题列表；全部可序列化时为空。
    """
    if value is None:
        return []
    if isinstance(value, bool):
        return []
    if isinstance(value, (str, int, float)):
        return []
    if isinstance(value, (list, tuple)):
        for i, item in enumerate(value):
            issues = validate_serializable(item, f"{field}[{i}]")
            if issues:
                return issues
        return []
    if isinstance(value, Mapping):
        for k, v in value.items():
            if not isinstance(k, str):
                return [ValidationIssue(
                    code="NON_STRING_KEY",
                    message=f"{field} 包含非字符串键: {type(k).__name__}",
                    field=field,
                )]
            issues = validate_serializable(v, f"{field}.{k}")
            if issues:
                return issues
        return []
    return [ValidationIssue(
        code="NOT_SERIALIZABLE",
        message=f"{field} 包含不可序列化的类型: {type(value).__name__}",
        field=field,
    )]


__all__ = [
    "CONTROL_CHAR_RE",
    "MAX_CALL_ARGS",
    "MAX_KWARGS_SERIALIZED_BYTES",
    "ValidationFailed",
    "ValidationIssue",
    "reject_unknown_fields",
    "require_fields",
    "require_mapping",
    "validate_enum",
    "validate_int_range",
    "validate_payload_size",
    "validate_serializable",
    "validate_string",
    "validate_uuid",
]
