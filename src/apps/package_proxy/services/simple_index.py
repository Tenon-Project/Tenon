"""PyPA Simple Repository API 项目页解析器（T05）。

按 Simple API 规范解析上游 HTML / JSON 项目页，输出 T01 向量格式的
结构化候选（文件名、绝对 URL、哈希、元数据、撤回、Requires-Python）。

安全边界：上游按实际 Content-Type 解析，拒绝登录页、异常页与不兼容
主版本；错误页不入库；%2B 等原始编码保留；相对链接依据最终响应 URL
解析；接受 PEP 658 / PEP 714 新旧元数据字段。
"""

from __future__ import annotations

import dataclasses
import json
import re
from html import unescape
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

MAX_SUPPORTED_MAJOR = 1
"""接受的 Simple JSON 主版本上限；更高主版本按不兼容拒绝。"""

_JSON_CONTENT_TYPES = (
    "application/vnd.pypi.simple.v1+json",
)
_HTML_CONTENT_TYPES = (
    "application/vnd.pypi.simple.v1+html",
    "text/html",
)

_META_FIELD_TO_SPEC = {
    # PEP 714 现行字段 → (HTML 属性名, JSON 字段名)
    "core-metadata": ("data-core-metadata", "core-metadata"),
    "dist-info-metadata": ("data-dist-info-metadata", "dist-info-metadata"),
}


class SimpleIndexError(ValueError):
    """项目页不可解析：错误页、登录页、结构非法或版本不兼容。"""

    def __init__(self, reason: str, content_type: str = "") -> None:
        """构造稳定业务错误。

        Args:
            reason: 稳定业务原因。
            content_type: 上游实际 Content-Type（诊断用，不含响应体）。
        """
        super().__init__(f"{reason}" + (f"（content-type={content_type}）" if content_type else ""))
        self.reason = reason
        self.content_type = content_type


@dataclasses.dataclass(frozen=True)
class IndexFileEntry:
    """项目页单个候选文件（与 T01 向量 FileExpectation 同构）。"""

    filename: str
    url: str
    hashes: dict[str, str]
    core_metadata_hash: str | None
    metadata_field: str | None
    requires_python: str | None
    yanked: bool
    yanked_reason: str | None


@dataclasses.dataclass(frozen=True)
class ParsedProjectPage:
    """解析后的项目页事实。"""

    name: str
    files: tuple[IndexFileEntry, ...]


def parse_project_page(
    body: str,
    *,
    content_type: str,
    final_url: str,
) -> ParsedProjectPage:
    """按实际 Content-Type 解析项目页。

    Args:
        body: 响应正文（UTF-8 已解码）。
        content_type: 上游实际 Content-Type（含参数按 ``;`` 截断）。
        final_url: 最终响应 URL——相对链接的解析基。

    Returns:
        结构化项目页。

    Raises:
        SimpleIndexError: Content-Type 不在支持集、JSON 主版本不兼容、
        结构非法或疑似登录/错误页。
    """
    normalized = content_type.split(";", 1)[0].strip().lower()
    if normalized in _JSON_CONTENT_TYPES:
        return _parse_json_page(body, final_url, content_type)
    if normalized in _HTML_CONTENT_TYPES:
        return _parse_html_page(body, final_url, content_type)
    raise SimpleIndexError("上游 Content-Type 不是受支持的 Simple API 类型", content_type)


# ---------------------------------------------------------------------------
# JSON 格式
# ---------------------------------------------------------------------------

def _parse_json_page(body: str, final_url: str, content_type: str) -> ParsedProjectPage:
    """解析 Simple JSON v1 项目页。"""
    try:
        payload = json.loads(body)
    except json.JSONDecodeError as exc:
        raise SimpleIndexError("JSON 项目页无法解析", content_type) from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("files"), list):
        raise SimpleIndexError("JSON 项目页结构非法", content_type)

    api_version = payload.get("meta", {}).get("api-version", "1.0") if isinstance(payload.get("meta"), dict) else "1.0"
    try:
        major = int(str(api_version).split(".", 1)[0])
    except ValueError as exc:
        raise SimpleIndexError("JSON 项目页主版本无法识别", content_type) from exc
    if major > MAX_SUPPORTED_MAJOR:
        raise SimpleIndexError("Simple JSON 主版本不兼容", content_type)

    name = payload.get("name", "")
    if not isinstance(name, str) or not name:
        raise SimpleIndexError("JSON 项目页缺项目名", content_type)

    entries: list[IndexFileEntry] = []
    for item in payload["files"]:
        if not isinstance(item, dict):
            raise SimpleIndexError("JSON 项目页文件条目结构非法", content_type)
        filename = item.get("filename", "")
        raw_url = item.get("url", "")
        if not isinstance(filename, str) or not isinstance(raw_url, str) or not filename:
            raise SimpleIndexError("JSON 项目页文件缺名称或 URL", content_type)
        hashes = item.get("hashes", {})
        if not isinstance(hashes, dict) or not all(
            isinstance(k, str) and isinstance(v, str) for k, v in hashes.items()
        ):
            hashes = {}
        meta_hash, meta_field = _read_json_metadata(item)
        requires_python = item.get("requires-python")
        if not isinstance(requires_python, str):
            requires_python = None
        yanked, yanked_reason = _read_json_yanked(item)
        entries.append(
            IndexFileEntry(
                filename=filename,
                url=urljoin(final_url, raw_url),
                hashes=hashes,
                core_metadata_hash=meta_hash,
                metadata_field=meta_field,
                requires_python=requires_python,
                yanked=yanked,
                yanked_reason=yanked_reason,
            )
        )
    return ParsedProjectPage(name=name, files=tuple(entries))


def _read_json_metadata(item: dict) -> tuple[str | None, str | None]:
    """读 JSON 文件的元数据声明（PEP 714 字段名 + 容忍旧别名）。"""
    for spec_field in ("core-metadata", "dist-info-metadata"):
        value = item.get(spec_field)
        if isinstance(value, str) and value:
            digest = _digest_from_meta_value(value)
            return digest, spec_field
    return None, None


def _digest_from_meta_value(value: str) -> str | None:
    """从元数据声明值提取摘要（``sha256=...`` 或裸 hex）。"""
    if "=" in value:
        algo, _, digest = value.partition("=")
        if algo.strip().lower() == "sha256" and len(digest) == 64:
            return digest
        return None
    if len(value) == 64:
        return value
    return None


def _read_json_yanked(item: dict) -> tuple[bool, str | None]:
    """读 JSON 撤回声明（布尔或 {reason} 对象）。"""
    yanked = item.get("yanked", False)
    if isinstance(yanked, dict):
        reason = yanked.get("reason")
        return True, reason if isinstance(reason, str) else None
    return bool(yanked), None


# ---------------------------------------------------------------------------
# HTML 格式
# ---------------------------------------------------------------------------

class _ProjectAnchorParser(HTMLParser):
    """提取项目页全部 ``<a>`` 锚点（文件名、href、元数据与撤回属性）。"""

    def __init__(self) -> None:
        """初始化解析器。"""
        super().__init__(convert_charrefs=False)
        self.entries: list[dict] = []
        self._current: dict | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        """锚点开始：记录 href 与全部相关属性。"""
        if tag != "a":
            return
        attr_map = {k.lower(): v for k, v in attrs}
        href = attr_map.get("href", "")
        if not href:
            return
        self._current = {
            "href": href,
            "data-requires-python": attr_map.get("data-requires-python"),
            "data-yanked": attr_map.get("data-yanked"),
            "meta_attr": None,
            "meta_value": None,
        }
        for spec_field, (html_attr, _json_field) in _META_FIELD_TO_SPEC.items():
            value = attr_map.get(html_attr)
            if isinstance(value, str) and value:
                self._current["meta_attr"] = html_attr
                self._current["meta_value"] = value
                self._current["meta_spec"] = spec_field
                break
        # 兼容 PEP 658 旧字段名 data-dist-info-metadata 之外的别名顺序无关紧要：
        # 现行两个字段都已在 _META_FIELD_TO_SPEC 覆盖

    def handle_data(self, data: str) -> None:
        """锚点文本即原始文件名。"""
        if self._current is not None:
            self._current.setdefault("text", "")
            self._current["text"] += data

    def handle_endtag(self, tag: str) -> None:
        """锚点结束：归档条目。"""
        if tag == "a" and self._current is not None:
            self.entries.append(self._current)
            self._current = None


def _parse_html_page(body: str, final_url: str, content_type: str) -> ParsedProjectPage:
    """解析 Simple HTML 项目页（含登录/错误页识别）。"""
    if _looks_like_error_or_login_page(body):
        raise SimpleIndexError("上游返回登录或错误页，拒绝入库", content_type)
    parser = _ProjectAnchorParser()
    parser.feed(body)
    entries: list[IndexFileEntry] = []
    seen_filenames: set[str] = set()
    for anchor in parser.entries:
        filename = unescape(anchor.get("text", "")).strip()
        if not filename:
            filename = _filename_from_href(anchor["href"])
        if not filename:
            continue
        hashes = _hashes_from_href(anchor["href"])
        yanked = anchor.get("data-yanked") is not None
        yanked_reason = anchor.get("data-yanked") if isinstance(anchor.get("data-yanked"), str) else None
        requires_python = anchor.get("data-requires-python")
        if not isinstance(requires_python, str):
            requires_python = None
        meta_hash = (
            _digest_from_meta_value(anchor["meta_value"]) if anchor.get("meta_value") else None
        )
        # 去掉 URL 片段后的基址参与相对解析
        base_url = anchor["href"].split("#", 1)[0]
        entries.append(
            IndexFileEntry(
                filename=filename,
                url=urljoin(final_url, base_url),
                hashes=hashes,
                core_metadata_hash=meta_hash,
                metadata_field=anchor.get("meta_spec") if meta_hash else None,
                requires_python=requires_python,
                yanked=yanked,
                yanked_reason=yanked_reason,
            )
        )
        seen_filenames.add(filename)
    return ParsedProjectPage(name=_name_from_url(final_url), files=tuple(entries))


_ERROR_LOGIN_MARKERS = (
    "<form",
    "sign in",
    "登录",
    "bad gateway",
    "internal server error",
    "service unavailable",
    "403 forbidden",
    "captcha",
)


def _looks_like_error_or_login_page(body: str) -> bool:
    """识别登录页 / 异常页特征（宽松正判，宁可拒绝不误入库）。"""
    lowered = body.lower()
    if "<a href=" in lowered:
        return False  # 有文件锚点的正常项目页
    return any(marker in lowered for marker in _ERROR_LOGIN_MARKERS)


def _hashes_from_href(href: str) -> dict[str, str]:
    """从 URL 片段提取 ``#sha256=...`` 哈希声明。"""
    fragment = href.split("#", 1)[1] if "#" in href else ""
    hashes: dict[str, str] = {}
    for part in fragment.split("&"):
        if "=" not in part:
            continue
        algo, _, digest = part.partition("=")
        algo = algo.strip().lower()
        if algo in {"sha256", "sha384", "sha512", "md5"} and digest:
            hashes[algo] = digest
    return hashes


def _filename_from_href(href: str) -> str:
    """从 URL 尾段推导文件名（保留原始编码）。"""
    path = href.split("#", 1)[0]
    return path.rsplit("/", 1)[-1] if "/" in path else ""


def _name_from_url(final_url: str) -> str:
    """从最终响应 URL 推导规范项目名（末段去尾斜杠）。"""
    path = urlsplit(final_url).path.rstrip("/")
    return path.rsplit("/", 1)[-1] if "/" in path else path
