"""Common parameter parsing helpers for Tenon plugins."""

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
    for value in values:
        if value not in (None, ""):
            return value
    return default


def parse_json(value: Any, default: Any = None) -> Any:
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
    if isinstance(value, Mapping):
        return dict(value)
    parsed = parse_json(value, default=None)
    if isinstance(parsed, Mapping):
        return dict(parsed)
    if default is None:
        return {}
    return dict(default)


def parse_json_list(value: Any, default: Sequence[Any] | None = None) -> list[Any]:
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    parsed = parse_json(value, default=None)
    if isinstance(parsed, list):
        return list(parsed)
    if default is None:
        return []
    return list(default)


def _normalize_list_item(value: Any, *, strip: bool, lower: bool) -> Any:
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
    if value in (None, ""):
        return list(default or [])

    result: list[Any] = []

    def append_item(item: Any):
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
    return parse_int(value, default=None)


def parse_positive_int(value: Any, default: int, maximum: int | None = None) -> int:
    parsed = parse_int(value, default=default, minimum=1, maximum=maximum)
    return default if parsed is None else int(parsed)


def normalize_language(
    value: Any,
    default: str = "zh-hans",
    *,
    supported: Sequence[str] | None = None,
) -> str:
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
    """A normalized, reusable pagination window."""

    page: int
    page_size: int

    def __post_init__(self):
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
        return (self.page - 1) * self.page_size

    @property
    def limit(self) -> int:
        return self.page_size

    def max_page(self, count: int, *, empty_is_one: bool = True) -> int:
        return get_max_page(count, self.page_size, empty_is_one=empty_is_one)

    def slice(self, sequence):
        return sequence[self.offset : self.offset + self.page_size]

    def to_dict(self, count: int | None = None, *, empty_is_one: bool = True) -> dict[str, int]:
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
