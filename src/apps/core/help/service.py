"""帮助文档检索服务。"""

from __future__ import annotations

from src.apps.auth.service import get_permissions, is_super_admin_user

from .builtin import ensure_builtin_help_registered
from .contracts import HelpActionSpec, HelpDocumentSpec, HelpGroupSpec, HelpSearchResult
from .registry import default_help_registry


def _user_access(user_id: int, is_superuser: bool) -> tuple[tuple[str, ...], bool]:
    """返回当前用户权限快照和最终超级管理员状态。"""

    normalized_user_id = int(user_id)
    permissions = get_permissions(normalized_user_id) if normalized_user_id > 0 else ()
    effective_superuser = bool(
        is_superuser
        or "all" in permissions
        or (normalized_user_id > 0 and is_super_admin_user(normalized_user_id))
    )
    return permissions, effective_superuser


def list_help_groups_for_user(
    user_id: int,
    *,
    language: str = "zh-CN",
    is_superuser: bool = False,
) -> tuple[HelpGroupSpec, ...]:
    """返回系统文档中心中当前用户可见的分组。"""

    permissions, effective_superuser = _user_access(user_id, is_superuser)
    ensure_builtin_help_registered()
    return default_help_registry.list_groups(
        language=language,
        permissions=permissions,
        is_superuser=effective_superuser,
    )


def list_help_documents_for_user(
    user_id: int,
    owner_kind: str,
    owner_id: str,
    group_id: str,
    *,
    language: str = "zh-CN",
    is_superuser: bool = False,
) -> tuple[HelpDocumentSpec, ...]:
    """返回当前用户可见的某个分组文档导航。"""

    permissions, effective_superuser = _user_access(user_id, is_superuser)
    ensure_builtin_help_registered()
    exact = default_help_registry.list_documents(
        owner_kind=owner_kind,
        owner_id=owner_id,
        group_id=group_id,
        language=language,
        permissions=permissions,
        is_superuser=effective_superuser,
    )
    if exact:
        return exact
    base_language = language.split("-", 1)[0]
    candidates = default_help_registry.list_documents(
        owner_kind=owner_kind,
        owner_id=owner_id,
        group_id=group_id,
        permissions=permissions,
        is_superuser=effective_superuser,
    )
    same_family = tuple(document for document in candidates if document.language.split("-", 1)[0] == base_language)
    return same_family or candidates


def get_help_document_for_user(
    user_id: int,
    owner_kind: str,
    owner_id: str,
    document_id: str,
    *,
    language: str = "zh-CN",
    is_superuser: bool = False,
) -> HelpDocumentSpec | None:
    """返回当前用户可读取的单个帮助文档。"""

    permissions, effective_superuser = _user_access(user_id, is_superuser)
    ensure_builtin_help_registered()
    return default_help_registry.get_document(
        owner_kind,
        owner_id,
        document_id,
        language=language,
        permissions=permissions,
        is_superuser=effective_superuser,
    )


def visible_help_actions_for_user(
    user_id: int,
    document: HelpDocumentSpec,
    *,
    is_superuser: bool = False,
) -> tuple[HelpActionSpec, ...]:
    """返回当前用户可执行的文档白名单动作。"""

    permissions, effective_superuser = _user_access(user_id, is_superuser)
    return default_help_registry.visible_actions(
        document,
        permissions=permissions,
        is_superuser=effective_superuser,
    )


def can_access_help_asset(
    user_id: int,
    owner_kind: str,
    owner_id: str,
    asset_path: str,
    *,
    is_superuser: bool = False,
) -> bool:
    """判断当前用户是否能读取被可见文档引用的资源。"""

    permissions, effective_superuser = _user_access(user_id, is_superuser)
    ensure_builtin_help_registered()
    return default_help_registry.can_access_asset(
        owner_kind,
        owner_id,
        asset_path,
        permissions=permissions,
        is_superuser=effective_superuser,
    )


def search_help_for_user(
    user_id: int,
    query: str,
    *,
    language: str = "zh-CN",
    limit: int = 5,
    is_superuser: bool = False,
) -> tuple[HelpSearchResult, ...]:
    """以最终用户权限为边界检索系统和已启用插件文档。"""

    permissions, effective_superuser = _user_access(user_id, is_superuser)
    ensure_builtin_help_registered()
    return default_help_registry.search(
        query,
        language=language,
        permissions=permissions,
        is_superuser=effective_superuser,
        limit=limit,
    )
