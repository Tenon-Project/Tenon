from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from django.core.serializers.json import DjangoJSONEncoder


def _format_scalar(value: Any) -> str:
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    return str(value)


def _compact_value(value: Any) -> str:
    if isinstance(value, list):
        if not value:
            return "[]"
        if all(not isinstance(item, (dict, list)) for item in value):
            return "[" + ", ".join(_format_scalar(item) for item in value) + "]"
        return json.dumps(value, ensure_ascii=False, cls=DjangoJSONEncoder)
    if isinstance(value, dict):
        if not value:
            return "{}"
        return json.dumps(value, ensure_ascii=False, cls=DjangoJSONEncoder)
    return _format_scalar(value)


def _collect_columns(items: list[dict[str, Any]]) -> list[str]:
    columns: list[str] = []
    for item in items:
        for key in item.keys():
            if key not in columns:
                columns.append(key)
    return columns


def _render_table(items: list[dict[str, Any]], indent: int) -> list[str]:
    prefix = "  " * indent
    if not items:
        return [f"{prefix}items: []"]

    columns = _collect_columns(items)
    widths = [len(column) for column in columns]
    rows: list[list[str]] = []
    for item in items:
        row = [_compact_value(item.get(column, "")) for column in columns]
        rows.append(row)
        for idx, cell in enumerate(row):
            widths[idx] = max(widths[idx], len(cell))

    def _format_row(values: Iterable[str]) -> str:
        cells = [str(value).ljust(widths[idx]) for idx, value in enumerate(values)]
        return f"{prefix}  " + " | ".join(cells)

    lines = [f"{prefix}items:"]
    lines.append(_format_row(columns))
    lines.append(f"{prefix}  " + "-+-".join("-" * width for width in widths))
    for row in rows:
        lines.append(_format_row(row))
    return lines


def _render_mapping(mapping: dict[str, Any], indent: int) -> list[str]:
    prefix = "  " * indent
    lines: list[str] = []
    for key, value in mapping.items():
        if key == "items" and isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
            lines.extend(_render_table(value, indent))
        elif key == "item" and isinstance(value, dict):
            lines.append(f"{prefix}item:")
            lines.extend(_render_mapping(value, indent + 1))
        elif isinstance(value, dict):
            if not value:
                lines.append(f"{prefix}{key}: {{}}")
            else:
                lines.append(f"{prefix}{key}:")
                lines.extend(_render_mapping(value, indent + 1))
        elif isinstance(value, list):
            lines.append(f"{prefix}{key}: {_compact_value(value)}")
        else:
            lines.append(f"{prefix}{key}: {_format_scalar(value)}")
    return lines


def format_command_result(result: dict[str, Any], *, json_output: bool = False) -> str:
    if json_output:
        return json.dumps(result, ensure_ascii=False, indent=2, cls=DjangoJSONEncoder)

    lines: list[str] = []
    for key in ("ok", "resource", "action", "dryRun"):
        if key in result:
            lines.append(f"{key}: {_format_scalar(result[key])}")

    if "message" in result:
        lines.append(f"message: {_compact_value(result['message'])}")

    for key, value in result.items():
        if key in {"ok", "resource", "action", "dryRun", "message", "data"}:
            continue
        lines.extend(_render_mapping({key: value}, 0))

    if "data" in result:
        data = result["data"]
        if isinstance(data, dict):
            lines.append("data:")
            lines.extend(_render_mapping(data, 1))
        elif isinstance(data, list):
            lines.append(f"data: {_compact_value(data)}")
        else:
            lines.append(f"data: {_format_scalar(data)}")

    return "\n".join(lines)
