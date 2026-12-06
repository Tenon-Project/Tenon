"""插件 Docsify 风格文档目录的清单校验和生命周期适配。"""

from __future__ import annotations

import os
import re
from pathlib import Path

from src.apps.core.help.contracts import HelpDocumentSpec, HelpGroupSpec
from src.apps.core.help.docs_directory import DocsDirectoryConfig, load_docs_directory, resolve_docs_asset
from src.apps.core.help.registry import default_help_registry


_GROUP_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$")
_PERMISSION_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,159}$")
_ICON_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,95}$")
_ALLOWED_DOCS_KEYS = frozenset({"directory", "group", "required_permissions"})
_ALLOWED_GROUP_KEYS = frozenset({"id", "title", "icon", "order"})


def _normalize_relative_directory(value: object) -> str:
    """校验插件实例目录内唯一的文档根目录。"""

    relative_path = str(value or "").strip().replace("\\", "/").strip("/")
    if not relative_path or os.path.isabs(relative_path):
        raise ValueError("docs.directory 必须是插件实例内相对目录")
    parts = tuple(part for part in relative_path.split("/") if part)
    if not parts or any(part in {".", ".."} for part in parts):
        raise ValueError("docs.directory 禁止路径穿越")
    return "/".join(parts)


def _normalize_permissions(value: object) -> tuple[str, ...]:
    """规范整个插件文档分组的最终用户权限。"""

    if value in (None, ""):
        return ()
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, list):
        raise ValueError("docs.required_permissions 必须是字符串或列表")
    permissions: list[str] = []
    for item in values:
        permission = str(item or "").strip()
        if not _PERMISSION_PATTERN.fullmatch(permission):
            raise ValueError(f"docs.required_permissions 包含非法权限: {permission}")
        permissions.append(permission)
    if len(permissions) > 8:
        raise ValueError("docs.required_permissions 最多声明 8 个权限")
    return tuple(dict.fromkeys(permissions))


def _normalize_group_titles(value: object, fallback: str) -> dict[str, str]:
    """规范分组的多语言标题。"""

    if isinstance(value, str):
        title = value.strip()
        if not title or len(title) > 120:
            raise ValueError("docs.group.title 不能为空且最多 120 字符")
        return {"default": title}
    if value in (None, ""):
        return {"default": fallback}
    if not isinstance(value, dict):
        raise ValueError("docs.group.title 必须是字符串或语言映射")
    titles: dict[str, str] = {}
    for raw_language, raw_title in value.items():
        language = str(raw_language or "").strip()
        title = str(raw_title or "").strip()
        if not language or not title or len(language) > 24 or len(title) > 120:
            raise ValueError("docs.group.title 包含非法语言或标题")
        titles[language] = title
    return titles or {"default": fallback}


def normalize_plugin_docs_definitions(plugin_id: str, raw_docs: object) -> dict[str, object]:
    """校验插件仅声明一个文档目录和一个系统文档分组。"""

    if raw_docs in (None, "", {}):
        return {}
    if not isinstance(raw_docs, dict):
        raise ValueError("docs 必须是对象")
    unknown_keys = set(raw_docs) - _ALLOWED_DOCS_KEYS
    if unknown_keys:
        raise ValueError(f"docs 包含未知字段: {', '.join(sorted(unknown_keys))}")
    raw_group = raw_docs.get("group") or {}
    if not isinstance(raw_group, dict):
        raise ValueError("docs.group 必须是对象")
    unknown_group_keys = set(raw_group) - _ALLOWED_GROUP_KEYS
    if unknown_group_keys:
        raise ValueError(f"docs.group 包含未知字段: {', '.join(sorted(unknown_group_keys))}")
    group_id = str(raw_group.get("id") or plugin_id).strip()
    if not _GROUP_ID_PATTERN.fullmatch(group_id):
        raise ValueError(f"docs.group.id 非法: {group_id}")
    icon = str(raw_group.get("icon") or "mdi-book-open-page-variant-outline").strip()
    if not _ICON_PATTERN.fullmatch(icon):
        raise ValueError(f"docs.group.icon 非法: {icon}")
    order = int(raw_group.get("order") or 500)
    if order < 0 or order > 5000:
        raise ValueError("docs.group.order 必须位于 0 到 5000")
    return {
        "directory": _normalize_relative_directory(raw_docs.get("directory")),
        "group": {
            "id": group_id,
            "title": _normalize_group_titles(raw_group.get("title"), plugin_id),
            "icon": icon,
            "order": order,
        },
        "required_permissions": list(_normalize_permissions(raw_docs.get("required_permissions"))),
    }


def _docs_root(plugin_dir: str, normalized_docs: dict[str, object]) -> Path:
    """解析文档根目录并确认其仍在插件实例目录内部。"""

    plugin_root = Path(plugin_dir).resolve()
    candidate = plugin_root / str(normalized_docs["directory"])
    if candidate.is_symlink():
        raise ValueError("docs.directory 禁止符号链接")
    resolved = candidate.resolve(strict=True)
    try:
        resolved.relative_to(plugin_root)
    except ValueError as exc:
        raise ValueError("docs.directory 越过插件实例目录") from exc
    if not resolved.is_dir():
        raise ValueError("docs.directory 不存在")
    return resolved


def build_plugin_docs_bundle(
    plugin_id: str,
    plugin_dir: str,
    raw_docs: object,
) -> tuple[tuple[HelpGroupSpec, ...], tuple[HelpDocumentSpec, ...]]:
    """校验插件文档目录并构造可注册的帮助契约。"""

    normalized = normalize_plugin_docs_definitions(plugin_id, raw_docs)
    if not normalized:
        return (), ()
    group = normalized["group"]
    if not isinstance(group, dict):
        raise ValueError("规范化 docs.group 结构非法")
    return load_docs_directory(DocsDirectoryConfig(
        owner_kind="plugin",
        owner_id=plugin_id,
        group_id=str(group["id"]),
        root_dir=_docs_root(plugin_dir, normalized),
        group_titles={str(key): str(value) for key, value in dict(group["title"]).items()},
        icon=str(group["icon"]),
        order=int(group["order"]),
        required_permissions=tuple(str(item) for item in normalized.get("required_permissions") or ()),
    ))


def register_plugin_docs(plugin_id: str, plugin_dir: str, raw_docs: object) -> None:
    """扫描插件文档目录并原子注册到系统文档分组。"""

    groups, documents = build_plugin_docs_bundle(plugin_id, plugin_dir, raw_docs)
    if not groups:
        default_help_registry.unregister_owner("plugin", plugin_id)
        return
    default_help_registry.register_bundle("plugin", plugin_id, groups, documents)


def resolve_plugin_docs_asset(plugin_id: str, plugin_dir: str, raw_docs: object, asset_path: str) -> Path:
    """解析一个已被可见文档引用的插件帮助资源。"""

    normalized = normalize_plugin_docs_definitions(plugin_id, raw_docs)
    if not normalized:
        raise ValueError("插件未声明帮助目录")
    return resolve_docs_asset(_docs_root(plugin_dir, normalized), asset_path)


def unregister_plugin_docs(plugin_id: str) -> None:
    """在插件禁用、卸载或重载时清理文档分组。"""

    default_help_registry.unregister_owner("plugin", plugin_id)
