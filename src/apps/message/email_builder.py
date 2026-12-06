"""可视化邮件模板编译器与白名单 HTML 消毒器。

将结构化积木块设计（design_schema）编译为兼容主流邮箱客户端（Gmail / Outlook /
Apple Mail / QQ / 网易）的 Table-based 内联 CSS 响应式 HTML，并在源码模式下提供
基于 HTMLParser 的严格白名单消毒（防御无引号属性、实体编码协议、斜杠分隔属性等绕过）。
"""
from __future__ import annotations

import html as html_lib
from html.parser import HTMLParser
import re
from typing import Any, Mapping
from urllib.parse import urlsplit

from src.apps.message.template_engine import render_safe_template

GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY = "__email_default__"

_HEX_COLOR_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
_LEVEL_COLORS = {
    "info": ("#1867C0", "#EEF5FD", "#1E4E8C"),
    "success": ("#16A34A", "#ECFDF3", "#166534"),
    "warning": ("#D97706", "#FFFBEB", "#92400E"),
    "error": ("#DC2626", "#FEF2F2", "#991B1B"),
}
_VALID_BLOCK_TYPES = frozenset({"heading", "text", "callout", "key_value", "button", "divider", "spacer"})
_ALLOWED_HTML_TAGS = frozenset({
    "html", "head", "body", "title", "table", "thead", "tbody", "tfoot", "tr", "td", "th",
    "div", "p", "span", "a", "img", "h1", "h2", "h3", "h4", "h5", "h6",
    "strong", "b", "em", "i", "u", "br", "hr", "ul", "ol", "li", "blockquote", "pre", "code",
})
_VOID_TAGS = frozenset({"br", "hr", "img"})
_STRIP_CONTENT_TAGS = frozenset({"script", "style", "iframe", "object", "embed", "svg", "math"})
_ALLOWED_ATTRS = frozenset({
    "style", "class", "align", "valign", "width", "height", "border",
    "cellpadding", "cellspacing", "role", "colspan", "rowspan", "bgcolor",
    "href", "target", "rel", "src", "alt", "title", "lang",
})
_UNSAFE_STYLE_RE = re.compile(r"(expression\s*\(|javascript\s*:|vbscript\s*:|url\s*\(|@import|behavior\s*:)", re.IGNORECASE)


_PLACEHOLDER_ONLY_RE = re.compile(r"^\{\{\s*[a-zA-Z_][a-zA-Z0-9_]*\s*\}\}$|^\{[a-zA-Z_][a-zA-Z0-9_]*\}$")


def _sanitize_url_attr(value: str, *, allow_placeholders: bool = False) -> str:
    decoded = html_lib.unescape(str(value or "")).strip()
    if allow_placeholders and _PLACEHOLDER_ONLY_RE.fullmatch(decoded):
        return decoded
    # 移除控制字符和空白再判定协议，防止 java\tscript: 绕过
    compact = re.sub(r"[\x00-\x20]+", "", decoded).lower()
    if compact.startswith(("http://", "https://", "mailto:")):
        return decoded
    return "#"


def _sanitize_style_attr(value: str) -> str:
    decoded = html_lib.unescape(str(value or ""))
    if _UNSAFE_STYLE_RE.search(decoded):
        return ""
    return decoded


class _WhitelistEmailHTMLSanitizer(HTMLParser):
    def __init__(self, *, allow_placeholders: bool = False) -> None:
        super().__init__(convert_charrefs=False)
        self._parts: list[str] = []
        self._skip_depth = 0
        self._allow_placeholders = allow_placeholders

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in _STRIP_CONTENT_TAGS:
            self._skip_depth += 1
            return
        if self._skip_depth > 0 or lower not in _ALLOWED_HTML_TAGS:
            return
        safe_attrs: list[str] = []
        for raw_name, raw_val in attrs:
            name = str(raw_name or "").strip().lower()
            if not name or name.startswith("on") or name not in _ALLOWED_ATTRS:
                continue
            val = "" if raw_val is None else str(raw_val)
            if name in {"href", "src"}:
                val = _sanitize_url_attr(val, allow_placeholders=self._allow_placeholders)
            elif name == "style":
                val = _sanitize_style_attr(val)
                if not val:
                    continue
            safe_attrs.append(f' {name}="{html_lib.escape(val, quote=True)}"')
        self._parts.append(f"<{lower}{''.join(safe_attrs)}>")

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lower = tag.lower()
        if lower in _STRIP_CONTENT_TAGS or self._skip_depth > 0 or lower not in _ALLOWED_HTML_TAGS:
            return
        self.handle_starttag(lower, attrs)

    def handle_endtag(self, tag: str) -> None:
        lower = tag.lower()
        if lower in _STRIP_CONTENT_TAGS:
            if self._skip_depth > 0:
                self._skip_depth -= 1
            return
        if self._skip_depth > 0 or lower not in _ALLOWED_HTML_TAGS or lower in _VOID_TAGS:
            return
        self._parts.append(f"</{lower}>")

    def handle_data(self, data: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(html_lib.escape(data, quote=False))

    def handle_entityref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(f"&{name};")

    def handle_charref(self, name: str) -> None:
        if self._skip_depth == 0:
            self._parts.append(f"&#{name};")

    def result(self) -> str:
        return "".join(self._parts)


def default_email_design_schema() -> dict[str, Any]:
    """返回开箱即用的现代默认可视化邮件设计 Schema。"""
    return {
        "version": 1,
        "theme": {
            "accentColor": "#1867C0",
            "backgroundColor": "#F3F6FA",
            "cardRadius": 12,
            "showHeader": True,
            "headerTitle": "{site_name}",
            "footerText": "此邮件由 {site_name} 自动发送，请勿直接回复。",
        },
        "blocks": [
            {
                "id": "greeting",
                "type": "heading",
                "text": "你好，{recipient_name}",
                "level": "h2",
                "align": "left",
            },
            {
                "id": "summary",
                "type": "callout",
                "tone": "auto",
                "title": "{title}",
                "text": "{content}",
            },
            {
                "id": "cta",
                "type": "button",
                "label": "{link_label}",
                "url": "{action_url}",
                "align": "left",
                "color": "accent",
            },
            {
                "id": "divider-1",
                "type": "divider",
            },
            {
                "id": "meta-note",
                "type": "text",
                "text": "发送时间：{created_at}",
                "muted": True,
                "align": "left",
            },
        ],
    }


def _safe_color(value: object, fallback: str) -> str:
    if not isinstance(value, str):
        return fallback
    candidate = value.strip()
    return candidate if _HEX_COLOR_RE.fullmatch(candidate) else fallback


def _safe_http_url(value: object) -> str:
    if not isinstance(value, str):
        return ""
    raw = value.strip()
    if not raw or len(raw) > 1000:
        return ""
    parsed = urlsplit(raw)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        return ""
    return raw


def _safe_align(value: object) -> str:
    return value if isinstance(value, str) and value in {"left", "center", "right"} else "left"


def _safe_heading_level(value: object) -> str:
    return value if isinstance(value, str) and value in {"h1", "h2", "h3"} else "h2"


def _safe_tone(value: object) -> str:
    return value if isinstance(value, str) and value in {"auto", "info", "success", "warning", "error"} else "auto"


def normalize_email_design_schema(raw: Any) -> dict[str, Any]:
    """校验并规范化可视化邮件设计 JSON，安全容错非法标量/嵌套类型。"""
    default_schema = default_email_design_schema()
    if not isinstance(raw, Mapping):
        return default_schema
    raw_theme = raw.get("theme") if isinstance(raw.get("theme"), Mapping) else {}
    default_theme = default_schema["theme"]
    try:
        card_radius = max(0, min(24, int(raw_theme.get("cardRadius", default_theme["cardRadius"]))))
    except (TypeError, ValueError):
        card_radius = default_theme["cardRadius"]
    theme = {
        "accentColor": _safe_color(raw_theme.get("accentColor"), default_theme["accentColor"]),
        "backgroundColor": _safe_color(raw_theme.get("backgroundColor"), default_theme["backgroundColor"]),
        "cardRadius": card_radius,
        "showHeader": bool(raw_theme.get("showHeader", True)),
        "headerTitle": str(raw_theme.get("headerTitle", default_theme["headerTitle"]) or "")[:120],
        "footerText": str(raw_theme.get("footerText", default_theme["footerText"]) or "")[:300],
    }

    raw_blocks = raw.get("blocks")
    if not isinstance(raw_blocks, list):
        return {"version": 1, "theme": theme, "blocks": default_schema["blocks"]}

    blocks: list[dict[str, Any]] = []
    for idx, item in enumerate(raw_blocks[:30]):
        if not isinstance(item, Mapping):
            continue
        raw_type = item.get("type")
        if not isinstance(raw_type, str):
            continue
        btype = raw_type.strip()
        if btype not in _VALID_BLOCK_TYPES:
            continue
        block_id = str(item.get("id") or f"block-{idx + 1}")[:48]
        if btype == "heading":
            blocks.append({
                "id": block_id,
                "type": "heading",
                "text": str(item.get("text") or "")[:300],
                "level": _safe_heading_level(item.get("level")),
                "align": _safe_align(item.get("align")),
            })
        elif btype == "text":
            blocks.append({
                "id": block_id,
                "type": "text",
                "text": str(item.get("text") or "")[:5000],
                "muted": bool(item.get("muted", False)),
                "align": _safe_align(item.get("align")),
            })
        elif btype == "callout":
            blocks.append({
                "id": block_id,
                "type": "callout",
                "tone": _safe_tone(item.get("tone")),
                "title": str(item.get("title") or "")[:200],
                "text": str(item.get("text") or "")[:5000],
            })
        elif btype == "key_value":
            raw_rows = item.get("rows") if isinstance(item.get("rows"), list) else []
            rows = []
            for row in raw_rows[:20]:
                if isinstance(row, Mapping):
                    rows.append({
                        "label": str(row.get("label") or "")[:80],
                        "value": str(row.get("value") or "")[:300],
                    })
            blocks.append({
                "id": block_id,
                "type": "key_value",
                "rows": rows,
            })
        elif btype == "button":
            raw_color = item.get("color")
            btn_color = raw_color if isinstance(raw_color, str) else "accent"
            blocks.append({
                "id": block_id,
                "type": "button",
                "label": str(item.get("label") or "")[:80],
                "url": str(item.get("url") or "")[:500],
                "align": _safe_align(item.get("align")),
                "color": btn_color[:16],
            })
        elif btype == "divider":
            blocks.append({"id": block_id, "type": "divider"})
        elif btype == "spacer":
            try:
                height = max(4, min(64, int(item.get("height", 16))))
            except (TypeError, ValueError):
                height = 16
            blocks.append({"id": block_id, "type": "spacer", "height": height})

    return {"version": 1, "theme": theme, "blocks": blocks}


def sanitize_email_html(raw_html: str, *, allow_placeholders: bool = False) -> str:
    """基于 HTMLParser 的严格白名单消毒，防御无引号/实体编码/斜杠分隔属性绕过。"""
    sanitizer = _WhitelistEmailHTMLSanitizer(allow_placeholders=allow_placeholders)
    sanitizer.feed(str(raw_html or ""))
    sanitizer.close()
    return sanitizer.result()


def _format_multiline_html(text: str) -> str:
    escaped = html_lib.escape(str(text or ""), quote=True)
    return escaped.replace("\r\n", "\n").replace("\r", "").replace("\n", "<br>")


def compile_visual_email_html(
    design_schema: Mapping[str, Any] | None,
    variables: Mapping[str, Any] | None = None,
    *,
    level: str = "info",
    preserve_placeholders: bool = False,
) -> str:
    """将可视化设计 JSON 编译为邮件客户端友好的内联 CSS Table HTML。

    当 ``preserve_placeholders=True`` 时保留原始 `{var}` 占位符，用于“从可视化导出 HTML 源码”。
    """
    schema = normalize_email_design_schema(design_schema)
    theme = schema["theme"]
    vars_map = {} if preserve_placeholders else dict(variables or {})
    level_key = level if isinstance(level, str) and level in _LEVEL_COLORS else "info"
    accent = theme["accentColor"]
    bg_color = theme["backgroundColor"]
    radius = theme["cardRadius"]

    def _r(tpl: str) -> str:
        return tpl if preserve_placeholders else render_safe_template(tpl, vars_map)

    rendered_blocks: list[str] = []
    for block in schema["blocks"]:
        btype = block["type"]
        if btype == "heading":
            text = _r(block["text"])
            if not text.strip():
                continue
            font_size = {"h1": "22px", "h2": "18px", "h3": "15px"}.get(block["level"], "18px")
            rendered_blocks.append(
                f'<tr><td style="padding:0 0 12px 0;text-align:{block["align"]};'
                f'font-size:{font_size};font-weight:700;line-height:1.4;color:#0F172A;">'
                f'{html_lib.escape(text, quote=True)}</td></tr>'
            )
        elif btype == "text":
            text = _r(block["text"])
            if not text.strip():
                continue
            color = "#64748B" if block.get("muted") else "#334155"
            size = "12px" if block.get("muted") else "14px"
            rendered_blocks.append(
                f'<tr><td style="padding:0 0 14px 0;text-align:{block["align"]};'
                f'font-size:{size};line-height:1.7;color:{color};">'
                f'{_format_multiline_html(text)}</td></tr>'
            )
        elif btype == "callout":
            tone = level_key if block.get("tone") == "auto" else block.get("tone", "info")
            border_c, fill_c, title_c = _LEVEL_COLORS.get(tone, _LEVEL_COLORS["info"])
            title_txt = _r(block.get("title", ""))
            body_txt = _r(block.get("text", ""))
            if not title_txt.strip() and not body_txt.strip():
                continue
            inner_parts = []
            if title_txt.strip():
                inner_parts.append(
                    f'<div style="font-size:15px;font-weight:700;color:{title_c};margin-bottom:6px;">'
                    f'{html_lib.escape(title_txt, quote=True)}</div>'
                )
            if body_txt.strip():
                inner_parts.append(
                    f'<div style="font-size:14px;line-height:1.7;color:#1E293B;">'
                    f'{_format_multiline_html(body_txt)}</div>'
                )
            rendered_blocks.append(
                f'<tr><td style="padding:0 0 16px 0;">'
                f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
                f'style="background:{fill_c};border-left:4px solid {border_c};border-radius:8px;">'
                f'<tr><td style="padding:14px 16px;">{"".join(inner_parts)}</td></tr>'
                f'</table></td></tr>'
            )
        elif btype == "key_value":
            rows_html = []
            for row in block.get("rows", []):
                k_txt = _r(row.get("label", ""))
                v_txt = _r(row.get("value", ""))
                if not k_txt.strip() and not v_txt.strip():
                    continue
                rows_html.append(
                    f'<tr>'
                    f'<td style="padding:8px 12px;width:32%;font-size:13px;color:#64748B;'
                    f'border-bottom:1px solid #E2E8F0;vertical-align:top;">'
                    f'{html_lib.escape(k_txt, quote=True)}</td>'
                    f'<td style="padding:8px 12px;font-size:13px;color:#0F172A;font-weight:500;'
                    f'border-bottom:1px solid #E2E8F0;vertical-align:top;">'
                    f'{_format_multiline_html(v_txt)}</td>'
                    f'</tr>'
                )
            if rows_html:
                rendered_blocks.append(
                    f'<tr><td style="padding:0 0 16px 0;">'
                    f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
                    f'style="border:1px solid #E2E8F0;border-radius:8px;border-collapse:separate;">'
                    f'{"".join(rows_html)}</table></td></tr>'
                )
        elif btype == "button":
            raw_btn_url = _r(block.get("url", ""))
            btn_url = raw_btn_url if preserve_placeholders else _safe_http_url(raw_btn_url)
            btn_label = _r(block.get("label", "")).strip() or "查看详情"
            if not btn_url:
                continue
            btn_color = accent if block.get("color") == "accent" else _safe_color(block.get("color"), accent)
            rendered_blocks.append(
                f'<tr><td style="padding:4px 0 18px 0;text-align:{block["align"]};">'
                f'<a href="{html_lib.escape(btn_url, quote=True)}" target="_blank" rel="noopener noreferrer" '
                f'style="display:inline-block;padding:10px 22px;background:{btn_color};color:#FFFFFF;'
                f'font-size:14px;font-weight:600;text-decoration:none;border-radius:8px;">'
                f'{html_lib.escape(btn_label, quote=True)}</a></td></tr>'
            )
        elif btype == "divider":
            rendered_blocks.append(
                '<tr><td style="padding:6px 0 14px 0;">'
                '<div style="height:1px;background:#E2E8F0;width:100%;"></div></td></tr>'
            )
        elif btype == "spacer":
            rendered_blocks.append(
                f'<tr><td style="height:{block["height"]}px;line-height:{block["height"]}px;font-size:1px;">&nbsp;</td></tr>'
            )

    header_html = ""
    if theme["showHeader"]:
        header_title = _r(theme["headerTitle"]) or ("{site_name}" if preserve_placeholders else str(vars_map.get("site_name") or "Tenon"))
        header_html = (
            f'<tr><td style="background:{accent};padding:20px 28px;'
            f'border-radius:{radius}px {radius}px 0 0;">'
            f'<div style="font-size:18px;font-weight:700;color:#FFFFFF;letter-spacing:0.2px;">'
            f'{html_lib.escape(header_title, quote=True)}</div></td></tr>'
        )
    footer_text = _r(theme["footerText"])
    footer_html = (
        f'<tr><td style="padding:18px 24px 0 24px;text-align:center;font-size:12px;'
        f'line-height:1.6;color:#94A3B8;">{html_lib.escape(footer_text, quote=True)}</td></tr>'
        if footer_text.strip()
        else ""
    )
    body_radius = f"0 0 {radius}px {radius}px" if theme["showHeader"] else f"{radius}px"
    page_title = "{title}" if preserve_placeholders else html_lib.escape(str(vars_map.get("title") or vars_map.get("site_name") or "Notification"), quote=True)

    return (
        f'<!DOCTYPE html><html lang="zh-CN"><head><meta charset="UTF-8">'
        f'<meta name="viewport" content="width=device-width,initial-scale=1.0">'
        f'<title>{page_title}</title></head>'
        f'<body style="margin:0;padding:0;background:{bg_color};'
        f'font-family:-apple-system,BlinkMacSystemFont,\'Segoe UI\',Roboto,\'Helvetica Neue\',Arial,sans-serif;">'
        f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        f'style="background:{bg_color};padding:28px 16px;">'
        f'<tr><td align="center">'
        f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0" '
        f'style="max-width:600px;width:100%;">'
        f'{header_html}'
        f'<tr><td style="background:#FFFFFF;padding:26px 28px;border-radius:{body_radius};'
        f'box-shadow:0 2px 10px rgba(15,23,42,0.06);">'
        f'<table role="presentation" width="100%" cellspacing="0" cellpadding="0">'
        f'{"".join(rendered_blocks)}'
        f'</table></td></tr>'
        f'{footer_html}'
        f'</table></td></tr></table></body></html>'
    )


def render_custom_email_html(raw_html: str, variables: Mapping[str, Any] | None = None) -> str:
    """渲染自定义 HTML 源码模板（变量先 HTML 转义，结果再经白名单 HTMLParser 消毒）。"""
    rendered = render_safe_template(raw_html, variables, html_escape=True)
    return sanitize_email_html(rendered)


__all__ = [
    "GLOBAL_EMAIL_DEFAULT_TEMPLATE_KEY",
    "compile_visual_email_html",
    "default_email_design_schema",
    "normalize_email_design_schema",
    "render_custom_email_html",
    "sanitize_email_html",
]
