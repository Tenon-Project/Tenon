from __future__ import annotations

import json
from collections.abc import Iterable
from typing import Any

from django.core.serializers.json import DjangoJSONEncoder


def _format_scalar(value: Any) -> str:
    """将标量值格式化为适合人类阅读的 CLI 字符串。

    Args:
        value: 待渲染的标量值。

    Returns:
        使用 JSON 风格布尔值与 ``null`` 的字符串表示。
    """
    if value is True:
        return "true"
    if value is False:
        return "false"
    if value is None:
        return "null"
    return str(value)


def _compact_value(value: Any) -> str:
    """将列表、字典或标量格式化为紧凑的单行文本。

    Args:
        value: 待渲染的值。

    Returns:
        适合表格单元格和行内字段的紧凑字符串。
    """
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
    """收集对象字典列表中按出现顺序去重的列名。

    Args:
        items: 字典行序列。

    Returns:
        有序的列名列表。
    """
    columns: list[str] = []
    for item in items:
        for key in item.keys():
            if key not in columns:
                columns.append(key)
    return columns


def _render_table(items: list[dict[str, Any]], indent: int) -> list[str]:
    """将字典列表渲染为对齐的 ASCII 表格。

    Args:
        items: 待渲染为表格行的字典列表。
        indent: 以两个空格为单位的缩进层级。

    Returns:
        格式化后的输出行列表。
    """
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
        """按计算出的列宽填充并格式化单行表格数据。

        Args:
            values: 与 ``columns`` 顺序对应的单元格字符串。

        Returns:
            带缩进且以竖线分隔的行字符串。
        """
        cells = [str(value).ljust(widths[idx]) for idx, value in enumerate(values)]
        return f"{prefix}  " + " | ".join(cells)

    lines = [f"{prefix}items:"]
    lines.append(_format_row(columns))
    lines.append(f"{prefix}  " + "-+-".join("-" * width for width in widths))
    for row in rows:
        lines.append(_format_row(row))
    return lines


def _render_mapping(mapping: dict[str, Any], indent: int) -> list[str]:
    """递归将映射字典渲染为缩进文本行与表格。

    Args:
        mapping: 待渲染的字典。
        indent: 以两个空格为单位的缩进层级。

    Returns:
        格式化后的输出行列表。
    """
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
    """将结构化 CLI 结果格式化为 JSON 或可读文本。

    Args:
        result: 命令结果字典。
        json_output: 为 True 时输出带缩进的 JSON，否则输出文本。

    Returns:
        格式化后的输出字符串。
    """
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
