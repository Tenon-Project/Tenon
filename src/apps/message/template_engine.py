"""安全模板渲染引擎。

严格只支持简单标识符占位符（`{var}` 与 `{{var}}`），禁止 Python `str.format` 的
属性访问（`{obj.__class__}`）与下标索引，避免模板注入与信息泄露。
"""
from __future__ import annotations

import html as html_lib
import re
from typing import Any, Mapping

_PLACEHOLDER_RE = re.compile(r"\{\{\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\}\}|\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


def render_safe_template(
    template: str,
    variables: Mapping[str, Any] | None = None,
    *,
    html_escape: bool = False,
    preserve_missing: bool = False,
) -> str:
    """使用白名单变量名安全渲染模板字符串。"""
    source = str(template or "")
    if not source:
        return ""
    mapping = variables if isinstance(variables, Mapping) else {}

    def _replace(match: re.Match[str]) -> str:
        key = match.group(1) or match.group(2) or ""
        if key not in mapping or mapping[key] is None:
            return match.group(0) if preserve_missing else ""
        value = str(mapping[key])
        if html_escape:
            return html_lib.escape(value, quote=True)
        return value

    return _PLACEHOLDER_RE.sub(_replace, source)


def render_param_mapping(
    param_mapping: Mapping[str, Any] | None,
    variables: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """渲染短信等外部渠道的变量映射字典。"""
    if not isinstance(param_mapping, Mapping):
        return {}
    rendered: dict[str, Any] = {}
    for key, raw_value in param_mapping.items():
        clean_key = str(key or "").strip()
        if not clean_key:
            continue
        if isinstance(raw_value, str):
            rendered[clean_key] = render_safe_template(raw_value, variables)
        else:
            rendered[clean_key] = raw_value
    return rendered


def extract_template_variables(template: str) -> list[str]:
    """提取模板中引用的去重变量名列表。"""
    seen: list[str] = []
    for match in _PLACEHOLDER_RE.finditer(str(template or "")):
        name = match.group(1) or match.group(2) or ""
        if name and name not in seen:
            seen.append(name)
    return seen


__all__ = [
    "extract_template_variables",
    "render_param_mapping",
    "render_safe_template",
]
