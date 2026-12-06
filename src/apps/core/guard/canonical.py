"""Guard payload 规范化与哈希。

规范化结果必须跨进程、跨数据库方言稳定：字典按键排序，序列只保留数组，
时间与 UUID 统一为字符串。任何不能稳定序列化的对象都会被拒绝，避免
"预检哈希" 与 "执行前哈希" 悄悄漂移。
"""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import date, datetime, time
from decimal import Decimal
from enum import Enum
from typing import TypeAlias
from uuid import UUID

JsonValue: TypeAlias = (
    None | bool | int | float | str | list["JsonValue"] | dict[str, "JsonValue"]
)


def _normalize(value: object) -> JsonValue:
    """把受支持的对象递归转换为 JSON 值。"""
    if value is None or isinstance(value, (bool, int, str)):
        return value
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise ValueError("payload 不允许 NaN 或无穷大")
        return value
    if isinstance(value, Enum):
        return _normalize(value.value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if dataclasses.is_dataclass(value) and not isinstance(value, type):
        return _normalize(dataclasses.asdict(value))
    if isinstance(value, Mapping):
        normalized: dict[str, JsonValue] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise TypeError("payload 映射的键必须是字符串")
            normalized[key] = _normalize(item)
        return normalized
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_normalize(item) for item in value]
    raise TypeError(f"payload 包含不可序列化类型: {type(value).__name__}")


def canonical_json(payload: Mapping[str, object]) -> str:
    """返回稳定排序、紧凑格式的 JSON 文本。"""
    normalized = _normalize(payload)
    return json.dumps(
        normalized,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )


def normalized_payload(payload: Mapping[str, object]) -> dict[str, JsonValue]:
    """返回可写入 JSONField 的普通字典。"""
    normalized = _normalize(payload)
    if not isinstance(normalized, dict):
        raise TypeError("payload 必须是映射")
    return normalized


def payload_hash(payload: Mapping[str, object]) -> str:
    """计算 payload 的 SHA-256 哈希。"""
    return hashlib.sha256(canonical_json(payload).encode("utf-8")).hexdigest()


def fingerprint(payload: Mapping[str, object], fields: Sequence[str]) -> str:
    """按指定字段计算参数指纹；字段为空时返回空串。"""
    selected = [str(name) for name in fields if str(name) in payload]
    if not selected:
        return ""
    subset = {name: payload[name] for name in selected}
    return payload_hash(subset)
