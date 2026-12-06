"""系统与插件帮助文档的公共注册和检索能力。"""

from .contracts import HelpActionSpec, HelpDocumentSpec, HelpGroupSpec, HelpSearchResult
from .registry import HelpRegistry, default_help_registry
from .service import (
    get_help_document_for_user,
    list_help_documents_for_user,
    list_help_groups_for_user,
    search_help_for_user,
    visible_help_actions_for_user,
)

__all__ = (
    "HelpActionSpec",
    "HelpDocumentSpec",
    "HelpGroupSpec",
    "HelpRegistry",
    "HelpSearchResult",
    "default_help_registry",
    "get_help_document_for_user",
    "list_help_documents_for_user",
    "list_help_groups_for_user",
    "search_help_for_user",
    "visible_help_actions_for_user",
)
