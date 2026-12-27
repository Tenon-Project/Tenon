"""插件 Guard 自定义确认卡片的安全读取与 srcdoc 组装。"""
from __future__ import annotations

import hashlib
import html
import re
from html.parser import HTMLParser
from pathlib import Path

from src.apps.core.guard.contracts import GuardDenied, GuardKindSpec
from src.apps.core.guard.registry import GuardRegistry, default_guard_registry

PLUGIN_CARD_MAX_BYTES = 256 * 1024
ALLOWED_PLUGIN_CARD_EXTENSIONS = frozenset({".html", ".js", ".mjs"})

STRICT_CSP_POLICY = (
    "default-src 'none'; "
    "script-src 'unsafe-inline'; "
    "style-src 'unsafe-inline'; "
    "img-src data:; "
    "font-src data:; "
    "connect-src 'none'; "
    "form-action 'none';"
)
STRICT_CSP_META = (
    f'<meta http-equiv="Content-Security-Policy" content="{STRICT_CSP_POLICY}">'
)
COLOR_SCHEME_META = '<meta name="color-scheme" content="light dark">'

_SCRIPT_CLOSE_RE = re.compile(r"</script", re.IGNORECASE)
_SAFE_ATTR_NAME_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_.:-]*$")
_VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


def _resolve_card_path(kind: GuardKindSpec) -> Path:
    """严格校验并解析插件确认卡片文件的真实路径。"""
    ui_rel = str(kind.ui_component or "").strip()
    if not ui_rel:
        raise GuardDenied("该操作类型未声明自定义确认卡片")
    if "\x00" in ui_rel or "\\" in ui_rel or ui_rel.startswith("/"):
        raise GuardDenied("插件卡片路径非法")
    parts = ui_rel.split("/")
    if len(parts) < 2 or parts[0] != "frontend" or any(part in {"", ".", ".."} for part in parts):
        raise GuardDenied("插件卡片路径必须位于 frontend/ 子目录内")

    plugin_dir_raw = str(kind.plugin_dir or "").strip()
    if not plugin_dir_raw:
        raise ValueError("插件目录未绑定")
    try:
        plugin_root = Path(plugin_dir_raw).resolve(strict=True)
    except OSError as exc:
        raise ValueError("插件目录不存在") from exc
    if not plugin_root.is_dir():
        raise ValueError("插件目录不存在")

    frontend_candidate = plugin_root / "frontend"
    if frontend_candidate.is_symlink():
        raise GuardDenied("插件卡片目录禁止符号链接")
    try:
        frontend_root = frontend_candidate.resolve(strict=True)
    except OSError as exc:
        raise ValueError("插件 frontend 目录不存在") from exc
    if not frontend_root.is_dir() or not frontend_root.is_relative_to(plugin_root) or frontend_root == plugin_root:
        raise GuardDenied("插件卡片目录越界")

    current = plugin_root
    for part in parts:
        current = current / part
        if current.is_symlink():
            raise GuardDenied("插件卡片路径禁止符号链接")

    try:
        resolved = current.resolve(strict=True)
    except OSError as exc:
        raise ValueError("插件卡片文件不存在") from exc

    if not resolved.is_relative_to(frontend_root) or resolved == frontend_root or not resolved.is_file():
        raise GuardDenied("插件卡片路径越界或不是普通文件")

    if resolved.suffix.lower() not in ALLOWED_PLUGIN_CARD_EXTENSIONS:
        raise ValueError("插件卡片仅支持 .html、.js 或 .mjs 文件")

    return resolved


class _PluginCardHTMLSanitizer(HTMLParser):
    """确定性清洗插件 HTML 卡片，剥离注释、<base> 与任意 http-equiv <meta>。"""

    def __init__(self) -> None:
        """初始化清洗器状态（head/body 分段收集与 head 安全标签跟踪）。"""
        super().__init__(convert_charrefs=False)
        self.head_parts: list[str] = []
        self.body_parts: list[str] = []
        self._in_head = False
        self._head_safe_tag: str | None = None

    @staticmethod
    def _format_attrs(attrs: list[tuple[str, str | None]]) -> str:
        """渲染属性串：仅保留合法属性名，值统一 HTML 转义。"""
        rendered: list[str] = []
        for raw_name, raw_val in attrs:
            name = (raw_name or "").strip()
            if not name or not _SAFE_ATTR_NAME_RE.match(name):
                continue
            if raw_val is None:
                rendered.append(f" {name}")
            else:
                rendered.append(f' {name}="{html.escape(raw_val, quote=True)}"')
        return "".join(rendered)

    @staticmethod
    def _is_blocked_meta(attrs: list[tuple[str, str | None]]) -> bool:
        """判断 meta 是否应被剥离（http-equiv / charset / color-scheme）。"""
        for raw_name, raw_val in attrs:
            lowered = (raw_name or "").strip().lower()
            if lowered in {"http-equiv", "charset"}:
                return True
            if lowered == "name" and (raw_val or "").strip().lower() == "color-scheme":
                return True
        return False

    def _close_open_head_safe_tag(self) -> None:
        """闭合尚未关闭的 head 内安全标签（title/style）。"""
        if self._head_safe_tag is not None:
            self.head_parts.append(f"</{self._head_safe_tag}>")
            self._head_safe_tag = None

    def _emit(self, text: str) -> None:
        """按当前解析位置（head 安全标签内或 body）写入对应分段。"""
        if self._in_head and self._head_safe_tag is not None:
            self.head_parts.append(text)
        else:
            self.body_parts.append(text)

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """处理开始标签：剥离 html/base，维护 head 上下文，head 内仅放行 title/style。"""
        lower = tag.lower()
        if lower in {"html", "base"}:
            return
        if lower == "head":
            self._in_head = True
            return
        if lower == "body":
            self._close_open_head_safe_tag()
            self._in_head = False
            return
        if lower == "meta":
            if self._is_blocked_meta(attrs):
                return
            rendered = f"<meta{self._format_attrs(attrs)}>"
            if self._in_head:
                self.head_parts.append(rendered)
            else:
                self.body_parts.append(rendered)
            return

        rendered = f"<{tag}{self._format_attrs(attrs)}>"
        if self._in_head and lower in {"title", "style"} and self._head_safe_tag is None:
            self._head_safe_tag = lower
            self.head_parts.append(rendered)
            return
        self._emit(rendered)

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """处理自闭合标签：按与开始标签相同的规则清洗输出。"""
        lower = tag.lower()
        if lower in {"html", "head", "body", "base"}:
            return
        if lower == "meta":
            if self._is_blocked_meta(attrs):
                return
            rendered = f"<meta{self._format_attrs(attrs)}>"
            if self._in_head:
                self.head_parts.append(rendered)
            else:
                self.body_parts.append(rendered)
            return
        self._emit(f"<{tag}{self._format_attrs(attrs)} />")

    def handle_endtag(self, tag: str) -> None:
        """处理结束标签：剥离结构性标签，闭合 head 安全标签后其余原样保留。"""
        lower = tag.lower()
        if lower in {"html", "base", "body"} or lower in _VOID_HTML_TAGS:
            if lower == "body":
                self._close_open_head_safe_tag()
                self._in_head = False
            return
        if lower == "head":
            self._close_open_head_safe_tag()
            self._in_head = False
            return
        if self._in_head and self._head_safe_tag == lower:
            self.head_parts.append(f"</{tag}>")
            self._head_safe_tag = None
            return
        self._emit(f"</{tag}>")

    def handle_data(self, data: str) -> None:
        """处理文本节点：head 内（非安全标签）的游离文本丢弃，其余保留。"""
        if self._in_head and self._head_safe_tag is None:
            if data.strip():
                self.body_parts.append(data)
            return
        self._emit(data)

    def handle_entityref(self, name: str) -> None:
        """处理命名实体引用，原样输出。"""
        self._emit(f"&{name};")

    def handle_charref(self, name: str) -> None:
        """处理数字字符引用，原样输出。"""
        self._emit(f"&#{name};")

    def handle_comment(self, data: str) -> None:
        """剥离 HTML 注释（回调占位）。"""
        # 彻底剥离所有 HTML 注释，杜绝 <!-- <head> --> 吞掉宿主 CSP
        return

    def handle_decl(self, decl: str) -> None:
        """剥离 DOCTYPE 等声明（由宿主统一重建）。"""
        return

    def handle_pi(self, data: str) -> None:
        """剥离处理指令（由宿主统一重建）。"""
        return

    def finish(self) -> tuple[str, str]:
        """结束解析并返回 (head 保留片段, body 清洗结果)。

        Returns:
            head 安全标签串与 body 内容串的二元组。
        """
        self.close()
        self._close_open_head_safe_tag()
        return "".join(self.head_parts), "".join(self.body_parts)


def _assemble_html_card(raw_html: str) -> str:
    """确定性清洗 HTML 卡片并由宿主重建规范外壳，保证严格 CSP 位于注释外 <head> 顶部。"""
    sanitizer = _PluginCardHTMLSanitizer()
    sanitizer.feed(raw_html)
    preserved_head_safe_tags, cleaned_body = sanitizer.finish()
    return (
        "<!DOCTYPE html>"
        "<html>"
        "<head>"
        '<meta charset="utf-8">'
        f"{COLOR_SCHEME_META}"
        f"{STRICT_CSP_META}"
        f"{preserved_head_safe_tags}"
        "</head>"
        f"<body>{cleaned_body}</body>"
        "</html>"
    )


def _assemble_script_card(raw_script: str, *, is_module: bool) -> str:
    """把 .js / .mjs 脚本包裹进带严格 CSP 的最小 HTML srcdoc 壳内。"""
    escaped_script = _SCRIPT_CLOSE_RE.sub(r"<\\/script", raw_script)
    script_open = '<script type="module">' if is_module else "<script>"
    return (
        "<!DOCTYPE html>\n"
        "<html>\n"
        "<head>\n"
        '  <meta charset="utf-8">\n'
        f"  {COLOR_SCHEME_META}\n"
        f"  {STRICT_CSP_META}\n"
        "</head>\n"
        "<body>\n"
        '  <div id="app"></div>\n'
        f"  {script_open}\n"
        f"{escaped_script}\n"
        "  </script>\n"
        "</body>\n"
        "</html>\n"
    )


def build_plugin_card_srcdoc(
    kind_id: str,
    *,
    registry: GuardRegistry | None = None,
) -> dict[str, str]:
    """读取插件声明的确认卡片文件并组装受严格 CSP 约束的 srcdoc。"""
    normalized = str(kind_id or "").strip()
    if not normalized:
        raise ValueError("kind_id 不能为空")
    if not normalized.startswith("plugin:"):
        raise GuardDenied("仅支持插件声明的确认卡片")

    active_registry = registry or default_guard_registry()
    kind = active_registry.get_kind(normalized)
    if not str(kind.ui_component or "").strip():
        raise GuardDenied("该操作类型未声明自定义确认卡片")

    card_path = _resolve_card_path(kind)
    stat_result = card_path.stat()
    if stat_result.st_size > PLUGIN_CARD_MAX_BYTES:
        raise ValueError("插件卡片文件大小超过 256 KB 上限")

    raw_bytes = card_path.read_bytes()
    if len(raw_bytes) > PLUGIN_CARD_MAX_BYTES:
        raise ValueError("插件卡片文件大小超过 256 KB 上限")

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("插件卡片文件必须是 UTF-8 编码文本") from exc

    suffix = card_path.suffix.lower()
    if suffix == ".html":
        html_str = _assemble_html_card(text)
    else:
        html_str = _assemble_script_card(text, is_module=(suffix == ".mjs"))

    return {
        "kind_id": kind.id,
        "plugin_id": kind.owner,
        "srcdoc": html_str,
        "sha256": hashlib.sha256(raw_bytes).hexdigest(),
    }
