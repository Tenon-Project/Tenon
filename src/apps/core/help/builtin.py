"""系统内置 Docsify 风格文档目录的惰性注册。"""

from __future__ import annotations

import threading
from pathlib import Path

from django.conf import settings

from .docs_directory import DocsDirectoryConfig, load_docs_directory
from .registry import HelpRegistry, default_help_registry


_BUILTIN_LOCK = threading.RLock()


def ensure_builtin_help_registered(registry: HelpRegistry = default_help_registry) -> None:
    """在首次检索或打开文档中心前注册系统文档分组。"""

    if registry.has_owner("system", "tenon"):
        return
    with _BUILTIN_LOCK:
        if registry.has_owner("system", "tenon"):
            return
        groups, documents = load_docs_directory(DocsDirectoryConfig(
            owner_kind="system",
            owner_id="tenon",
            group_id="system",
            root_dir=Path(settings.BASE_DIR).resolve() / "docs" / "help",
            group_titles={
                "zh-CN": "系统文档",
                "zh": "系统文档",
                "en-US": "System Documentation",
                "en": "System Documentation",
            },
            icon="mdi-book-open-page-variant-outline",
            order=10,
        ))
        registry.register_bundle("system", "tenon", groups, documents)
