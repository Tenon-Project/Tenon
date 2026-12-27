"""Docsify 风格 Markdown 目录的安全扫描与契约构建。"""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import cast
from urllib.parse import quote, unquote, urlsplit

import yaml

from .contracts import HelpActionKind, HelpActionSpec, HelpDocumentSpec, HelpGroupSpec, HelpOwnerKind


MAX_DOCS_FILES = 128
MAX_DOC_BYTES = 512 * 1024
MAX_DOCS_TOTAL_BYTES = 4 * 1024 * 1024
MAX_ASSET_BYTES = 8 * 1024 * 1024
_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
_TARGET_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")
_PERMISSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$")
_LOCALE_PATTERN = re.compile(r"^[a-z]{2}(?:-[A-Z]{2})?$")
_HEADING_PATTERN = re.compile(r"^#\s+(.+?)\s*$", re.MULTILINE)
_MARKDOWN_LINK_PATTERN = re.compile(r"(!?)\[([^\]]*)\]\(([^)]+)\)")
_SIDEBAR_LINK_PATTERN = re.compile(r"^\s*[-*+]\s+\[([^\]]+)\]\(([^)]+)\)", re.MULTILINE)
_ACTIVE_CONTENT_PATTERN = re.compile(
    r"<(?:script|iframe|object|embed|link|style)\b|\bon[a-z]+\s*=|javascript\s*:|data\s*:\s*text/html",
    re.IGNORECASE,
)
_FORBIDDEN_SCRIPT_SUFFIXES = frozenset({".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"})
_ALLOWED_ASSET_SUFFIXES = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico",
    ".pdf", ".txt", ".csv", ".json", ".xml",
})
_ALLOWED_FRONT_MATTER_KEYS = frozenset({
    "id", "title", "summary", "language", "tags", "required_permissions",
    "route", "version", "actions",
})


@dataclass(frozen=True)
class DocsDirectoryConfig:
    """描述一个系统或插件拥有的文档根目录。"""

    owner_kind: HelpOwnerKind
    owner_id: str
    group_id: str
    root_dir: Path
    group_titles: dict[str, str]
    icon: str = "mdi-book-open-page-variant-outline"
    order: int = 500
    required_permissions: tuple[str, ...] = ()


@dataclass(frozen=True)
class _ParsedDocument:
    """保存 Markdown 第一次扫描得到的中间结构。"""

    relative_path: str
    language: str
    document_id: str
    title: str
    summary: str
    body: str
    tags: tuple[str, ...]
    required_permissions: tuple[str, ...]
    route: str
    version: str
    actions: tuple[HelpActionSpec, ...]
    content_hash: str


def _normalize_identifier(value: object, field_name: str) -> str:
    """校验文档、分组和动作使用的稳定标识。"""

    normalized = str(value or "").strip()
    if not _ID_PATTERN.fullmatch(normalized):
        raise ValueError(f"{field_name} 非法: {normalized}")
    return normalized


def _normalize_permissions(value: object, field_name: str) -> tuple[str, ...]:
    """规范文档和动作声明的最终用户权限。"""

    if value in (None, ""):
        return ()
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list):
        raise ValueError(f"{field_name} 必须是字符串或列表")
    permissions: list[str] = []
    for item in values:
        permission = str(item or "").strip()
        if not _PERMISSION_PATTERN.fullmatch(permission):
            raise ValueError(f"{field_name} 包含非法权限: {permission}")
        permissions.append(permission)
    if len(permissions) > 8:
        raise ValueError(f"{field_name} 最多声明 8 个权限")
    return tuple(dict.fromkeys(permissions))


def _normalize_route(value: object, field_name: str, *, required: bool = False) -> str:
    """仅接受站内绝对路径，拒绝协议、跨站地址和控制字符。"""

    route = str(value or "").strip()
    if not route:
        if required:
            raise ValueError(f"{field_name} 不能为空")
        return ""
    parsed = urlsplit(route)
    if parsed.scheme or parsed.netloc or not route.startswith("/") or len(route) > 512:
        raise ValueError(f"{field_name} 必须是长度受控的站内绝对路径")
    if any(ord(character) < 32 for character in route):
        raise ValueError(f"{field_name} 包含控制字符")
    return route


def _normalize_actions(value: object, document_id: str) -> tuple[HelpActionSpec, ...]:
    """只接受导航、高亮和聚焦三类声明式动作。"""

    if value in (None, ""):
        return ()
    if not isinstance(value, list) or len(value) > 12:
        raise ValueError(f"文档 {document_id} actions 必须是最多 12 项的列表")
    actions: list[HelpActionSpec] = []
    seen: set[str] = set()
    allowed_keys = {"id", "kind", "label", "route", "target", "required_permissions"}
    for raw_action in value:
        if not isinstance(raw_action, dict):
            raise ValueError(f"文档 {document_id} actions 必须是对象列表")
        unknown_keys = set(raw_action) - allowed_keys
        if unknown_keys:
            raise ValueError(f"帮助动作包含未知字段: {', '.join(sorted(unknown_keys))}")
        action_id = _normalize_identifier(raw_action.get("id"), "help.actions.id")
        if action_id in seen:
            raise ValueError(f"文档 {document_id} 包含重复 action id: {action_id}")
        seen.add(action_id)
        kind_value = str(raw_action.get("kind") or "").strip()
        if kind_value not in {"navigate", "highlight", "focus"}:
            raise ValueError(f"帮助动作 {action_id} kind 非法: {kind_value}")
        label = str(raw_action.get("label") or "").strip()
        if not label or len(label) > 80:
            raise ValueError(f"帮助动作 {action_id} label 不能为空且最多 80 字符")
        route = _normalize_route(raw_action.get("route"), f"help.actions.{action_id}.route", required=kind_value == "navigate")
        target = str(raw_action.get("target") or "").strip()
        if kind_value in {"highlight", "focus"} and not _TARGET_PATTERN.fullmatch(target):
            raise ValueError(f"帮助动作 {action_id} 必须声明合法 target")
        if kind_value == "navigate" and target:
            raise ValueError(f"帮助动作 {action_id} navigate 不得声明 target")
        actions.append(HelpActionSpec(
            action_id=action_id,
            kind=cast(HelpActionKind, kind_value),
            label=label,
            route=route,
            target=target,
            required_permissions=_normalize_permissions(
                raw_action.get("required_permissions"),
                f"help.actions.{action_id}.required_permissions",
            ),
        ))
    return tuple(actions)


# macOS 元数据目录：`.AppleDouble` 内是被去掉 `._` 前缀的正常文件名，
# 只看文件名无法识别，必须按路径组件整体跳过。
_MACOS_METADATA_DIRECTORIES = frozenset({
    ".AppleDouble",
    ".Spotlight-V100",
    ".Trashes",
    ".fseventsd",
})

_MACOS_METADATA_FILES = frozenset({".DS_Store", "Icon\r"})


def _assert_safe_tree(root: Path) -> tuple[Path, ...]:
    """拒绝脚本、符号链接、特殊文件和过大的文档目录。"""

    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"帮助目录不存在或为符号链接: {root}")
    markdown_files: list[Path] = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"帮助目录禁止符号链接: {path.relative_to(root)}")
        if not path.is_file():
            continue
        # macOS 在非 APFS 卷上会为每个文件写一份 AppleDouble 伴随文件（._name），
        # 内容不是文本。它们既不是用户文档也不能解析，直接忽略而不是让整次
        # 文档加载失败（一个伴随文件足以让服务启动中断）。
        if _is_macos_metadata_path(path, root):
            continue
        suffix = path.suffix.lower()
        if suffix in _FORBIDDEN_SCRIPT_SUFFIXES:
            raise ValueError(f"帮助目录禁止自定义脚本: {path.relative_to(root)}")
        if suffix == ".md":
            markdown_files.append(path)
    if len(markdown_files) > MAX_DOCS_FILES:
        raise ValueError(f"帮助目录最多包含 {MAX_DOCS_FILES} 个 Markdown 文件")
    return tuple(markdown_files)


def _is_macos_metadata_path(path: Path, root: Path) -> bool:
    """判断路径是否为 macOS 生成的元数据，非文档内容。

    需要同时覆盖两类布局：
    - 伴随文件：与目标文件同目录的 ``._name``；
    - 元数据目录：``.AppleDouble/README.md`` 这类，文件名本身正常，
      只能靠祖先目录组件识别。
    """

    try:
        relative_parts = path.relative_to(root).parts
    except ValueError:
        relative_parts = path.parts
    for part in relative_parts[:-1]:
        if part in _MACOS_METADATA_DIRECTORIES:
            return True
    name = path.name
    return name.startswith("._") or name in _MACOS_METADATA_FILES


def _parse_front_matter(content: str, relative_path: str) -> tuple[dict[str, object], str]:
    """解析受控 YAML front matter，并移除元数据块。"""

    if not content.startswith("---\n"):
        return {}, content
    closing = content.find("\n---\n", 4)
    if closing < 0 or closing > 64 * 1024:
        raise ValueError(f"Markdown front matter 未闭合: {relative_path}")
    raw_metadata = yaml.safe_load(content[4:closing]) or {}
    if not isinstance(raw_metadata, dict):
        raise ValueError(f"Markdown front matter 必须是对象: {relative_path}")
    unknown_keys = set(raw_metadata) - _ALLOWED_FRONT_MATTER_KEYS
    if unknown_keys:
        raise ValueError(f"Markdown front matter 包含未知字段: {', '.join(sorted(unknown_keys))}")
    return {str(key): value for key, value in raw_metadata.items()}, content[closing + 5:]


def _infer_language(relative_path: str, metadata: dict[str, object]) -> str:
    """优先使用 front matter，其次使用第一层语言目录。"""

    explicit = str(metadata.get("language") or "").strip()
    if explicit:
        if len(explicit) > 24:
            raise ValueError(f"文档 language 过长: {relative_path}")
        return explicit
    first_part = relative_path.split("/", 1)[0]
    return first_part if _LOCALE_PATTERN.fullmatch(first_part) else "zh-CN"


def _default_document_id(relative_path: str, language: str) -> str:
    """根据 Docsify 风格路径生成稳定文档 ID。"""

    path = relative_path
    if path.startswith(f"{language}/"):
        path = path[len(language) + 1:]
    stem = path[:-3] if path.lower().endswith(".md") else path
    if stem.lower() == "readme":
        stem = "index"
    return _normalize_identifier(stem.replace("/", ".").replace("_", "-"), "help.document.id")


def _first_summary(body: str, title: str) -> str:
    """提取首个普通段落作为默认摘要。"""

    paragraphs = re.split(r"\n\s*\n", body)
    for paragraph in paragraphs:
        text = " ".join(line.strip() for line in paragraph.splitlines() if line.strip())
        if not text or text.startswith("#") or text.startswith("```"):
            continue
        cleaned = re.sub(r"[`*_>#\[\]()]", " ", text)
        summary = " ".join(cleaned.split())
        if summary:
            return summary[:500]
    return title


def _parse_document(path: Path, root: Path) -> _ParsedDocument:
    """读取单个 Markdown 文件并构造中间结构。"""

    relative_path = path.relative_to(root).as_posix()
    payload = path.read_bytes()
    if len(payload) > MAX_DOC_BYTES:
        raise ValueError(f"Markdown 文件超过 {MAX_DOC_BYTES} 字节: {relative_path}")
    try:
        content = payload.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"Markdown 文件必须使用 UTF-8: {relative_path}") from exc
    if _ACTIVE_CONTENT_PATTERN.search(content):
        raise ValueError(f"Markdown 包含脚本或活动 HTML: {relative_path}")
    metadata, body = _parse_front_matter(content, relative_path)
    language = _infer_language(relative_path, metadata)
    document_id = _normalize_identifier(
        metadata.get("id") or _default_document_id(relative_path, language),
        "help.document.id",
    )
    heading = _HEADING_PATTERN.search(body)
    title = str(metadata.get("title") or (heading.group(1).strip() if heading else path.stem)).strip()
    if not title or len(title) > 160:
        raise ValueError(f"文档 title 不能为空且最多 160 字符: {relative_path}")
    summary = str(metadata.get("summary") or _first_summary(body, title)).strip()
    if not summary or len(summary) > 500:
        raise ValueError(f"文档 summary 不能为空且最多 500 字符: {relative_path}")
    raw_tags = metadata.get("tags") or []
    if not isinstance(raw_tags, list) or len(raw_tags) > 16:
        raise ValueError(f"文档 tags 必须是最多 16 项的列表: {relative_path}")
    tags = tuple(dict.fromkeys(str(tag or "").strip() for tag in raw_tags if str(tag or "").strip()))
    if any(len(tag) > 48 for tag in tags):
        raise ValueError(f"文档 tag 最多 48 字符: {relative_path}")
    return _ParsedDocument(
        relative_path=relative_path,
        language=language,
        document_id=document_id,
        title=title,
        summary=summary,
        body=body,
        tags=tags,
        required_permissions=_normalize_permissions(metadata.get("required_permissions"), f"{relative_path}.required_permissions"),
        route=_normalize_route(metadata.get("route"), f"{relative_path}.route"),
        version=str(metadata.get("version") or "1").strip()[:32] or "1",
        actions=_normalize_actions(metadata.get("actions"), document_id),
        content_hash=hashlib.sha256(payload).hexdigest(),
    )


def _safe_relative_target(root: Path, source_path: str, target_path: str) -> tuple[Path, str]:
    """解析 Markdown 相对目标并确认其仍位于文档根目录。"""

    decoded = unquote(target_path).replace("\\", "/")
    if not decoded or os.path.isabs(decoded):
        raise ValueError(f"Markdown 相对资源路径非法: {target_path}")
    source_parent = Path(source_path).parent
    candidate = root / source_parent / decoded
    if candidate.is_symlink():
        raise ValueError(f"Markdown 资源禁止符号链接: {target_path}")
    resolved = candidate.resolve(strict=True)
    try:
        relative = resolved.relative_to(root.resolve()).as_posix()
    except ValueError as exc:
        raise ValueError(f"Markdown 资源路径越过文档目录: {target_path}") from exc
    if not resolved.is_file():
        raise ValueError(f"Markdown 资源不存在: {target_path}")
    return resolved, relative


def resolve_docs_asset(root: Path, asset_path: str) -> Path:
    """解析 API 请求中的文档资源路径并执行同等安全校验。"""

    decoded = unquote(str(asset_path or "")).replace("\\", "/")
    if not decoded or os.path.isabs(decoded):
        raise ValueError("文档资源路径非法")
    candidate = root.resolve() / decoded
    if candidate.is_symlink():
        raise ValueError("文档资源禁止符号链接")
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(root.resolve())
    except ValueError as exc:
        raise ValueError("文档资源路径越过文档目录") from exc
    if not resolved.is_file() or resolved.suffix.lower() not in _ALLOWED_ASSET_SUFFIXES:
        raise ValueError("文档资源类型不允许")
    if resolved.stat().st_size > MAX_ASSET_BYTES:
        raise ValueError("文档资源超过大小限制")
    return resolved


def _rewrite_markdown_links(
    document: _ParsedDocument,
    root: Path,
    owner_kind: HelpOwnerKind,
    owner_id: str,
    path_to_document: dict[str, _ParsedDocument],
) -> tuple[str, tuple[str, ...]]:
    """将相对文档和资源路径转换为系统文档中心受控 URL。"""

    asset_paths: list[str] = []

    def replace(match: re.Match[str]) -> str:
        """改写单个 Markdown 链接：相对路径转受控 URL，非法目标抛错。"""
        image_marker, label, raw_destination = match.groups()
        destination = raw_destination.strip()
        if not destination:
            return match.group(0)
        destination_path = destination.split(maxsplit=1)[0].strip("<>")
        parsed = urlsplit(destination_path)
        scheme = parsed.scheme.lower()
        if parsed.netloc:
            raise ValueError(f"Markdown 协议相对地址不允许: {destination_path}")
        if scheme:
            if image_marker or scheme not in {"http", "https", "mailto"}:
                raise ValueError(f"Markdown 链接协议不允许: {destination_path}")
            return match.group(0)
        if image_marker and destination_path.startswith(("#", "/")):
            raise ValueError(f"Markdown 图片必须引用文档目录内的相对资源: {destination_path}")
        if destination_path.startswith("#") or destination_path.startswith("/"):
            return match.group(0)
        resolved, relative = _safe_relative_target(root, document.relative_path, parsed.path)
        suffix = resolved.suffix.lower()
        if suffix == ".md":
            target = path_to_document.get(relative)
            if target is None:
                raise ValueError(f"Markdown 链接目标未注册: {relative}")
            rewritten = (
                f"/help?owner_kind={quote(owner_kind)}&owner_id={quote(owner_id)}"
                f"&document={quote(target.document_id)}"
            )
            if parsed.fragment:
                rewritten = f"{rewritten}#{quote(parsed.fragment)}"
        else:
            if suffix not in _ALLOWED_ASSET_SUFFIXES:
                raise ValueError(f"Markdown 资源类型不允许: {relative}")
            if resolved.stat().st_size > MAX_ASSET_BYTES:
                raise ValueError(f"Markdown 资源超过 {MAX_ASSET_BYTES} 字节: {relative}")
            asset_paths.append(relative)
            rewritten = f"/api/help/assets/{owner_kind}/{quote(owner_id)}/{quote(relative, safe='/')}"
            if parsed.fragment:
                rewritten = f"{rewritten}#{quote(parsed.fragment)}"
        return f"{image_marker}[{label}]({rewritten})"

    rewritten = _MARKDOWN_LINK_PATTERN.sub(replace, document.body)
    return rewritten, tuple(dict.fromkeys(asset_paths))


def _sidebar_navigation(root: Path, documents: tuple[_ParsedDocument, ...]) -> dict[str, tuple[str, int]]:
    """读取各语言 `_sidebar.md`，返回文档路径对应的标题和顺序。"""

    path_map = {document.relative_path: document for document in documents}
    navigation: dict[str, tuple[str, int]] = {}
    for sidebar in sorted(root.rglob("_sidebar.md")):
        content = sidebar.read_text(encoding="utf-8")
        if _ACTIVE_CONTENT_PATTERN.search(content):
            raise ValueError(f"_sidebar.md 包含活动内容: {sidebar.relative_to(root)}")
        for order, match in enumerate(_SIDEBAR_LINK_PATTERN.finditer(content), start=1):
            title, destination = match.groups()
            path_value = destination.strip().split(maxsplit=1)[0].strip("<>")
            parsed = urlsplit(path_value)
            if parsed.scheme or path_value.startswith("#") or path_value.startswith("/"):
                continue
            _, relative = _safe_relative_target(root, sidebar.relative_to(root).as_posix(), parsed.path)
            if relative in path_map:
                navigation[relative] = (title.strip()[:160], order)
    return navigation


def load_docs_directory(config: DocsDirectoryConfig) -> tuple[tuple[HelpGroupSpec, ...], tuple[HelpDocumentSpec, ...]]:
    """扫描一个 Docsify 风格目录并返回分组和文档契约。"""

    root = config.root_dir.resolve()
    markdown_files = _assert_safe_tree(root)
    document_files = tuple(path for path in markdown_files if not path.name.startswith("_"))
    total_bytes = sum(path.stat().st_size for path in document_files)
    if total_bytes > MAX_DOCS_TOTAL_BYTES:
        raise ValueError(f"帮助文档总大小超过 {MAX_DOCS_TOTAL_BYTES} 字节")
    parsed_documents = tuple(_parse_document(path, root) for path in document_files)
    duplicate_keys: set[tuple[str, str]] = set()
    for document in parsed_documents:
        key = (document.document_id, document.language.lower())
        if key in duplicate_keys:
            raise ValueError(f"重复帮助文档: {document.document_id}/{document.language}")
        duplicate_keys.add(key)
    path_map = {document.relative_path: document for document in parsed_documents}
    navigation = _sidebar_navigation(root, parsed_documents)
    documents: list[HelpDocumentSpec] = []
    languages: set[str] = set()
    home_by_language: dict[str, str] = {}
    for document in parsed_documents:
        rewritten, assets = _rewrite_markdown_links(
            document,
            root,
            config.owner_kind,
            config.owner_id,
            path_map,
        )
        languages.add(document.language)
        relative_without_language = document.relative_path
        if relative_without_language.startswith(f"{document.language}/"):
            relative_without_language = relative_without_language[len(document.language) + 1:]
        if relative_without_language.lower() == "readme.md":
            home_by_language[document.language] = document.document_id
        nav_title, nav_order = navigation.get(document.relative_path, (document.title, 500))
        documents.append(HelpDocumentSpec(
            document_id=document.document_id,
            group_id=config.group_id,
            owner_kind=config.owner_kind,
            owner_id=config.owner_id,
            language=document.language,
            title=document.title,
            summary=document.summary,
            content=rewritten,
            tags=document.tags,
            route=document.route,
            required_permissions=tuple(dict.fromkeys((*config.required_permissions, *document.required_permissions))),
            actions=document.actions,
            version=document.version,
            content_hash=document.content_hash,
            source_path=document.relative_path,
            navigation_title=nav_title,
            navigation_order=nav_order,
            asset_paths=assets,
        ))
    groups = tuple(HelpGroupSpec(
        group_id=config.group_id,
        owner_kind=config.owner_kind,
        owner_id=config.owner_id,
        language=language,
        title=(
            config.group_titles.get(language)
            or config.group_titles.get(language.split("-", 1)[0])
            or config.group_titles.get("default")
            or config.owner_id
        ),
        icon=config.icon,
        order=config.order,
        home_document_id=home_by_language.get(language, next(
            (document.document_id for document in documents if document.language == language),
            "",
        )),
        required_permissions=config.required_permissions,
    ) for language in sorted(languages or {"zh-CN"}))
    return groups, tuple(documents)
