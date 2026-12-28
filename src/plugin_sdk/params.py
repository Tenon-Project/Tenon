"""Tenon 插件通用参数解析辅助工具。"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any


_TRUE_STRINGS = frozenset({"1", "true", "yes", "on", "y", "t", "enabled", "enable"})
_FALSE_STRINGS = frozenset({"0", "false", "no", "off", "n", "f", "disabled", "disable"})
_LANGUAGE_ALIASES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("zh-hant", ("zh-hant", "zh-tw", "zh-hk", "zh-mo")),
    ("zh-hans", ("zh-hans", "zh-cn", "zh-sg", "zh")),
    ("en", ("en", "en-us", "en-gb")),
    ("ja", ("ja", "ja-jp")),
)


def first_value(*values: Any, default: Any = None) -> Any:
    """返回候选值中第一个非空值。

    Args:
        *values: 按优先级排列的候选值。
        default: 所有候选值都为空时返回的默认值。

    Returns:
        第一个不属于 ``None`` 或空字符串的值；全部为空时返回 ``default``。
    """
    for value in values:
        if value not in (None, ""):
            return value
    return default


def parse_json(value: Any, default: Any = None) -> Any:
    """把 JSON 文本解析为 Python 对象。

    Args:
        value: JSON 字符串、bytes 或已是对象的值。
        default: 值为空或解析失败时返回的默认值。

    Returns:
        解析后的对象；值为空或无法解析时返回 ``default``。
    """
    if value in (None, ""):
        return default
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return default
    return value


def parse_json_object(value: Any, default: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """把值解析为 JSON 对象（dict）。

    Args:
        value: JSON 文本、映射或任意可解析值。
        default: 无法得到映射时使用的默认映射。

    Returns:
        普通 dict；无法得到映射时返回 ``default`` 的副本或空 dict。
    """
    if isinstance(value, Mapping):
        return dict(value)
    parsed = parse_json(value, default=None)
    if isinstance(parsed, Mapping):
        return dict(parsed)
    if default is None:
        return {}
    return dict(default)


def parse_json_list(value: Any, default: Sequence[Any] | None = None) -> list[Any]:
    """把值解析为 JSON 列表。

    Args:
        value: JSON 文本、列表/元组/集合或任意可解析值。
        default: 无法得到列表时使用的默认序列。

    Returns:
        普通 list；无法得到列表时返回 ``default`` 的副本或空列表。
    """
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    parsed = parse_json(value, default=None)
    if isinstance(parsed, list):
        return list(parsed)
    if default is None:
        return []
    return list(default)


def _normalize_list_item(value: Any, *, strip: bool, lower: bool) -> Any:
    """归一化单个列表项：可选去空白、转小写，空值返回 None。"""
    if value in (None, ""):
        return None
    if isinstance(value, bytes):
        value = value.decode("utf-8", errors="ignore")
    if isinstance(value, str):
        text = value.strip() if strip else value
        if lower:
            text = text.lower()
        return text or None
    return value


def _dedupe_values(values: list[Any]) -> list[Any]:
    """按出现顺序去重，不可哈希元素以 repr 兜底比较。"""
    seen_hashable: set[Any] = set()
    seen_unhashable: set[str] = set()
    result: list[Any] = []
    for value in values:
        try:
            if value in seen_hashable:
                continue
            seen_hashable.add(value)
        except TypeError:
            marker = repr(value)
            if marker in seen_unhashable:
                continue
            seen_unhashable.add(marker)
        result.append(value)
    return result


def parse_list(
    value: Any,
    default: Sequence[Any] | None = None,
    *,
    separator: str | None = ",",
    strip: bool = True,
    lower: bool = False,
    drop_empty: bool = True,
    unique: bool = False,
) -> list[Any]:
    """把多种形态的值解析为列表。

    支持 JSON 数组文本、分隔符字符串、嵌套序列与 bytes，
    可选项包括去空白、转小写、丢弃空项与去重。

    Args:
        value: 待解析的原始值。
        default: 解析结果为空时返回的默认序列。
        separator: 字符串分隔符；``None`` 表示不按分隔符拆分。
        strip: 是否去除每项首尾空白。
        lower: 是否将字符串项转为小写。
        drop_empty: 是否丢弃解析后为空的项。
        unique: 是否对结果去重。

    Returns:
        解析后的列表；结果为空且提供 ``default`` 时返回其副本。
    """
    if value in (None, ""):
        return list(default or [])

    result: list[Any] = []

    def append_item(item: Any):
        """递归展开嵌套序列，并按分隔符拆分字符串后追加到结果。"""
        if isinstance(item, (list, tuple, set, frozenset)):
            for nested in item:
                append_item(nested)
            return
        if isinstance(item, bytes):
            item = item.decode("utf-8", errors="ignore")
        if isinstance(item, str) and separator is not None:
            parts = item.split(separator)
            for part in parts:
                normalized = _normalize_list_item(part, strip=strip, lower=lower)
                if normalized is None:
                    if drop_empty:
                        continue
                    result.append("")
                    continue
                result.append(normalized)
            return
        normalized = _normalize_list_item(item, strip=strip, lower=lower)
        if normalized is None:
            if drop_empty:
                return
            result.append("")
            return
        result.append(normalized)

    if isinstance(value, str) and value.startswith("[") and value.endswith("]"):
        try:
            parsed = json.loads(value)
        except Exception:
            parsed = None
        if isinstance(parsed, list):
            append_item(parsed)
        else:
            append_item(value)
    else:
        append_item(value)

    if unique:
        result = _dedupe_values(result)
    if not result and default is not None:
        return list(default)
    return result


def parse_csv(
    value: Any,
    default: Sequence[str] | None = None,
    *,
    separator: str = ",",
    strip: bool = True,
    lower: bool = False,
    drop_empty: bool = True,
    unique: bool = False,
) -> list[str]:
    """把值解析为字符串列表（CSV 形态）。

    Args:
        value: 待解析的原始值，通常为分隔符字符串。
        default: 解析结果为空时返回的默认序列。
        separator: 字符串分隔符。
        strip: 是否去除每项首尾空白。
        lower: 是否将字符串项转为小写。
        drop_empty: 是否丢弃空项。
        unique: 是否去重。

    Returns:
        清洗后的字符串列表。
    """
    items = parse_list(
        value,
        default=default,
        separator=separator,
        strip=strip,
        lower=lower,
        drop_empty=drop_empty,
        unique=unique,
    )
    return [str(item).strip() if strip else str(item) for item in items if not (drop_empty and str(item).strip() == "")]


def parse_choice(
    value: Any,
    choices: Sequence[Any] | Mapping[Any, Any],
    default: Any = None,
    *,
    strip: bool = True,
    lower: bool = True,
):
    """把值归一化为候选集合中的规范值。

    Args:
        value: 待归一化的原始值。
        choices: 候选序列，或「别名 → 规范值」映射。
        default: 值为空或不在候选集合内时返回的默认值。
        strip: 是否去除首尾空白。
        lower: 是否转小写后再匹配。

    Returns:
        匹配到的规范值；未匹配时返回 ``default``。
    """
    normalized_value = parse_text(value, default="", strip=strip, lower=lower) or ""
    if not normalized_value:
        return default

    if isinstance(choices, Mapping):
        iterable = choices.items()
    else:
        iterable = ((choice, choice) for choice in choices)

    normalized_choices: dict[str, Any] = {}
    for raw_choice, canonical in iterable:
        normalized_choice = parse_text(raw_choice, default="", strip=strip, lower=lower) or ""
        if normalized_choice:
            normalized_choices[normalized_choice] = canonical
    return normalized_choices.get(normalized_value, default)


def parse_text(value: Any, default: str | None = None, *, strip: bool = True, lower: bool = False) -> str | None:
    """把值解析为可选文本。

    Args:
        value: 待解析的原始值（支持 str/bytes/int/float）。
        default: 值为空、类型不符或清洗后为空时返回的默认值。
        strip: 是否去除首尾空白。
        lower: 是否转为小写。

    Returns:
        清洗后的字符串；无法解析时返回 ``default``。
    """
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return default
    if isinstance(value, bytes):
        text = value.decode("utf-8", errors="ignore")
    elif isinstance(value, (str, int, float)):
        text = str(value)
    else:
        return default
    if strip:
        text = text.strip()
    if not text:
        return default
    if lower:
        text = text.lower()
    return text


def parse_bool(value: Any, default: bool = False) -> bool:
    """把值解析为布尔值。

    Args:
        value: 待解析的原始值（bool/int 或常见真值字符串）。
        default: 值为空或无法识别时返回的默认值。

    Returns:
        解析后的布尔值。
    """
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    text = str(value).strip().lower()
    if not text:
        return default
    if text in _TRUE_STRINGS:
        return True
    if text in _FALSE_STRINGS:
        return False
    return default


def parse_int(
    value: Any,
    default: int | None = None,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
) -> int | None:
    """把值解析为带边界约束的整数。

    Args:
        value: 待解析的原始值。
        default: 值为空、类型不符或低于下限时返回的默认值。
        minimum: 允许的最小值（含）。
        maximum: 允许的最大值（含）；超过上限时截断返回 ``maximum``。

    Returns:
        解析后的整数；无效时返回 ``default``，高于上限时返回 ``maximum``。
    """
    if value in (None, ""):
        return default
    if isinstance(value, bool):
        return default
    try:
        parsed = int(value)
    except (TypeError, ValueError):
        return default
    if minimum is not None and parsed < minimum:
        return default
    if maximum is not None and parsed > maximum:
        return maximum
    return parsed


def parse_optional_int(value: Any) -> int | None:
    """把值解析为可选整数。

    Args:
        value: 待解析的原始值。

    Returns:
        解析后的整数；无效时返回 ``None``。
    """
    return parse_int(value, default=None)


def parse_positive_int(value: Any, default: int, maximum: int | None = None) -> int:
    """把值解析为正整数。

    Args:
        value: 待解析的原始值。
        default: 值为空或无效时返回的默认值。
        maximum: 允许的最大值（含）；超过上限时截断返回 ``maximum``。

    Returns:
        大于等于 1 的整数；无效时返回 ``default``。
    """
    parsed = parse_int(value, default=default, minimum=1, maximum=maximum)
    return default if parsed is None else int(parsed)


def normalize_language(
    value: Any,
    default: str = "zh-hans",
    *,
    supported: Sequence[str] | None = None,
) -> str:
    """把语言标识归一化为规范语言代码。

    支持常见别名（如 ``zh-CN`` → ``zh-hans``、``en-US`` → ``en``），
    提供受支持列表时优先回落到该列表内的语言。

    Args:
        value: 原始语言标识（如 ``Accept-Language`` 片段）。
        default: 无法识别时返回的默认语言代码。
        supported: 受支持的语言代码列表；提供时用于回落匹配。

    Returns:
        规范化的语言代码。
    """
    text = parse_text(value, default="", lower=True) or ""
    token = text.split(",", 1)[0].split(";", 1)[0].strip()
    if not token:
        return default

    candidates = [token]
    for canonical, aliases in _LANGUAGE_ALIASES:
        if token == canonical or any(token.startswith(alias) for alias in aliases):
            candidates.insert(0, canonical)
            break

    if supported:
        supported_map = {str(item).strip().lower(): str(item).strip() for item in supported if str(item).strip()}
        for candidate in candidates:
            normalized = supported_map.get(candidate.lower())
            if normalized:
                return normalized
        default_normalized = supported_map.get(str(default).strip().lower())
        if default_normalized:
            return default_normalized
        if supported_map:
            return next(iter(supported_map.values()))
    return candidates[0] if candidates else default


def get_max_page(count: int, size: int, *, empty_is_one: bool = False) -> int:
    """计算总页数。

    Args:
        count: 总记录数。
        size: 每页条数。
        empty_is_one: 总数为空时是否返回 1（而非 0）。

    Returns:
        向上取整的总页数；每页条数非正时返回 0。
    """
    try:
        total = int(count)
    except (TypeError, ValueError):
        total = 0
    try:
        page_size = int(size)
    except (TypeError, ValueError):
        page_size = 0
    if page_size <= 0:
        return 0
    if total <= 0:
        return 1 if empty_is_one else 0
    return (total + page_size - 1) // page_size


@dataclass(frozen=True)
class PaginationSpec:
    """归一化、可复用的分页窗口。"""

    page: int
    page_size: int

    def __post_init__(self):
        """校验页码与每页条数必须为精确正整数。"""
        if isinstance(self.page, bool) or not isinstance(self.page, int):
            raise ValueError("PaginationSpec.page must be an int")
        if isinstance(self.page_size, bool) or not isinstance(self.page_size, int):
            raise ValueError("PaginationSpec.page_size must be an int")
        if self.page < 1:
            raise ValueError("PaginationSpec.page must be >= 1")
        if self.page_size < 1:
            raise ValueError("PaginationSpec.page_size must be >= 1")

    @property
    def offset(self) -> int:
        """返回当前页的起始偏移量（0 基）。"""
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        """返回每页条数（与 ``page_size`` 相同）。"""
        return self.page_size

    def max_page(self, count: int, *, empty_is_one: bool = True) -> int:
        """计算给定总数下的最大页数。

        Args:
            count: 总记录数。
            empty_is_one: 总数为空时是否返回 1。

        Returns:
            最大页数。
        """
        return get_max_page(count, self.page_size, empty_is_one=empty_is_one)

    def slice(self, sequence):
        """按当前分页窗口截取序列。

        Args:
            sequence: 待截取的序列。

        Returns:
            当前页对应的子序列。
        """
        return sequence[self.offset : self.offset + self.page_size]

    def to_dict(self, count: int | None = None, *, empty_is_one: bool = True) -> dict[str, int]:
        """转换为分页元数据字典。

        Args:
            count: 总记录数；提供时附加 ``max_page`` 字段。
            empty_is_one: 总数为空时 ``max_page`` 是否返回 1。

        Returns:
            包含 ``page`` / ``page_size`` / ``offset`` / ``limit`` 的字典。
        """
        payload = {
            "page": self.page,
            "page_size": self.page_size,
            "offset": self.offset,
            "limit": self.limit,
        }
        if count is not None:
            payload["max_page"] = self.max_page(count, empty_is_one=empty_is_one)
        return payload


__all__ = [
    "PaginationSpec",
    "first_value",
    "get_max_page",
    "normalize_language",
    "parse_json",
    "parse_json_list",
    "parse_json_object",
    "parse_choice",
    "parse_csv",
    "parse_bool",
    "parse_int",
    "parse_list",
    "parse_optional_int",
    "parse_positive_int",
    "parse_text",
]
