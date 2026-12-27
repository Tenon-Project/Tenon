"""线程安全的帮助文档注册表与轻量级全文检索。"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable

from .contracts import HelpActionSpec, HelpDocumentSpec, HelpGroupSpec, HelpSearchResult


_WORD_PATTERN = re.compile(r"[a-z0-9][a-z0-9_.:-]*|[\u3400-\u9fff]+", re.IGNORECASE)
_MARKDOWN_PATTERN = re.compile(r"[`*_>#\[\]()]")


def _normalize_text(value: str) -> str:
    """统一空白和大小写，供检索评分使用。"""

    return " ".join(str(value or "").lower().split())


def _tokenize(value: str) -> tuple[str, ...]:
    """生成英文词和中文二元词，避免依赖具体分词库。"""

    tokens: list[str] = []
    for match in _WORD_PATTERN.findall(_normalize_text(value)):
        if re.fullmatch(r"[\u3400-\u9fff]+", match):
            tokens.append(match)
            tokens.extend(match[index:index + 2] for index in range(max(0, len(match) - 1)))
        else:
            tokens.append(match)
    return tuple(dict.fromkeys(token for token in tokens if token))


def _permission_grants(required: tuple[str, ...], granted: frozenset[str], is_superuser: bool) -> bool:
    """判断当前用户是否满足文档或动作的全部权限。"""

    if not required or is_superuser or "all" in granted:
        return True
    for permission in required:
        if permission in granted:
            continue
        if any(item.endswith(".*") and permission.startswith(item[:-1]) for item in granted):
            continue
        return False
    return True


def _language_weight(document_language: str, requested_language: str) -> float:
    """为当前语言和同语言族文档提供稳定排序加权。"""

    document = str(document_language or "").lower()
    requested = str(requested_language or "").lower()
    if not requested or not document:
        return 1.0
    if document == requested:
        return 1.35
    if document.split("-", 1)[0] == requested.split("-", 1)[0]:
        return 1.2
    return 0.7


def _plain_text(content: str) -> str:
    """移除少量 Markdown 标点，生成适合展示的摘要文本。"""

    return " ".join(_MARKDOWN_PATTERN.sub(" ", content).split())


def _build_excerpt(document: HelpDocumentSpec, query_tokens: tuple[str, ...]) -> str:
    """从首个命中位置附近生成长度受控的结果摘要。"""

    content = _plain_text(document.content)
    lowered = content.lower()
    positions = [lowered.find(token) for token in query_tokens if lowered.find(token) >= 0]
    center = min(positions) if positions else 0
    start = max(0, center - 90)
    end = min(len(content), start + 360)
    prefix = "..." if start else ""
    suffix = "..." if end < len(content) else ""
    return f"{prefix}{content[start:end].strip()}{suffix}"


class HelpRegistry:
    """按所有者原子注册文档，并执行权限感知的轻量检索。"""

    def __init__(self) -> None:
        """初始化可重入锁与空的分组/文档存储。"""
        self._lock = threading.RLock()
        self._groups: dict[str, HelpGroupSpec] = {}
        self._documents: dict[str, HelpDocumentSpec] = {}

    def register_bundle(
        self,
        owner_kind: str,
        owner_id: str,
        groups: Iterable[HelpGroupSpec],
        documents: Iterable[HelpDocumentSpec],
    ) -> None:
        """原子替换某个所有者的文档分组和全部文档。"""

        normalized_groups = tuple(groups)
        normalized_documents = tuple(documents)
        expected_owner = (str(owner_kind), str(owner_id))
        group_keys: set[str] = set()
        available_group_ids: set[str] = set()
        for group in normalized_groups:
            if (group.owner_kind, group.owner_id) != expected_owner:
                raise ValueError("帮助分组所有者与注册请求不一致")
            if group.registry_key in group_keys:
                raise ValueError(f"重复帮助分组: {group.registry_key}")
            group_keys.add(group.registry_key)
            available_group_ids.add(group.group_id)
        document_keys: set[str] = set()
        for document in normalized_documents:
            if (document.owner_kind, document.owner_id) != expected_owner:
                raise ValueError("帮助文档所有者与注册请求不一致")
            if document.group_id not in available_group_ids:
                raise ValueError(f"帮助文档引用未注册分组: {document.group_id}")
            if document.registry_key in document_keys:
                raise ValueError(f"重复帮助文档: {document.registry_key}")
            document_keys.add(document.registry_key)

        with self._lock:
            retained_groups = {
                key: value
                for key, value in self._groups.items()
                if (value.owner_kind, value.owner_id) != expected_owner
            }
            retained_documents = {
                key: value
                for key, value in self._documents.items()
                if (value.owner_kind, value.owner_id) != expected_owner
            }
            retained_groups.update({group.registry_key: group for group in normalized_groups})
            retained_documents.update({document.registry_key: document for document in normalized_documents})
            self._groups = retained_groups
            self._documents = retained_documents

    def has_owner(self, owner_kind: str, owner_id: str) -> bool:
        """判断注册表是否已有指定所有者的完整文档分组。"""

        expected_owner = (str(owner_kind), str(owner_id))
        with self._lock:
            return any(
                (group.owner_kind, group.owner_id) == expected_owner
                for group in self._groups.values()
            )

    def unregister_owner(self, owner_kind: str, owner_id: str) -> None:
        """删除某个所有者注册的全部文档。"""

        expected_owner = (str(owner_kind), str(owner_id))
        with self._lock:
            self._groups = {
                key: value
                for key, value in self._groups.items()
                if (value.owner_kind, value.owner_id) != expected_owner
            }
            self._documents = {
                key: value
                for key, value in self._documents.items()
                if (value.owner_kind, value.owner_id) != expected_owner
            }

    def list_groups(
        self,
        *,
        language: str = "zh-CN",
        permissions: Iterable[str] = (),
        is_superuser: bool = False,
    ) -> tuple[HelpGroupSpec, ...]:
        """返回当前用户可见且最匹配当前语言的分组快照。"""

        granted = frozenset(str(item) for item in permissions if str(item or "").strip())
        with self._lock:
            groups = tuple(self._groups.values())
        visible = [
            group
            for group in groups
            if _permission_grants(group.required_permissions, granted, is_superuser)
        ]
        visible.sort(key=lambda group: (
            -_language_weight(group.language, language),
            group.order,
            group.title,
        ))
        selected: dict[tuple[str, str, str], HelpGroupSpec] = {}
        for group in visible:
            key = (group.owner_kind, group.owner_id, group.group_id)
            selected.setdefault(key, group)
        return tuple(sorted(selected.values(), key=lambda group: (group.order, group.title)))

    def list_documents(
        self,
        *,
        owner_kind: str = "",
        owner_id: str = "",
        group_id: str = "",
        language: str = "",
        permissions: Iterable[str] = (),
        is_superuser: bool = False,
    ) -> tuple[HelpDocumentSpec, ...]:
        """返回过滤所有者、分组、语言和权限后的文档快照。"""

        with self._lock:
            documents = tuple(self._documents.values())
        granted = frozenset(str(item) for item in permissions if str(item or "").strip())
        filtered = [
            document
            for document in documents
            if (not owner_kind or document.owner_kind == owner_kind)
            and (not owner_id or document.owner_id == owner_id)
            and (not group_id or document.group_id == group_id)
            and (not language or document.language.lower() == language.lower())
            and _permission_grants(document.required_permissions, granted, is_superuser)
        ]
        filtered.sort(key=lambda document: (
            document.navigation_order,
            document.navigation_title or document.title,
            document.document_id,
        ))
        return tuple(filtered)

    def get_document(
        self,
        owner_kind: str,
        owner_id: str,
        document_id: str,
        *,
        language: str = "zh-CN",
        permissions: Iterable[str] = (),
        is_superuser: bool = False,
    ) -> HelpDocumentSpec | None:
        """返回当前用户可见且语言最匹配的单个文档。"""

        candidates = self.list_documents(
            owner_kind=owner_kind,
            owner_id=owner_id,
            permissions=permissions,
            is_superuser=is_superuser,
        )
        matches = [document for document in candidates if document.document_id == document_id]
        matches.sort(key=lambda document: -_language_weight(document.language, language))
        return matches[0] if matches else None

    def can_access_asset(
        self,
        owner_kind: str,
        owner_id: str,
        asset_path: str,
        *,
        permissions: Iterable[str] = (),
        is_superuser: bool = False,
    ) -> bool:
        """仅允许读取至少被一个可见文档引用的静态资源。"""

        return any(
            asset_path in document.asset_paths
            for document in self.list_documents(
                owner_kind=owner_kind,
                owner_id=owner_id,
                permissions=permissions,
                is_superuser=is_superuser,
            )
        )

    def visible_actions(
        self,
        document: HelpDocumentSpec,
        *,
        permissions: Iterable[str] = (),
        is_superuser: bool = False,
    ) -> tuple[HelpActionSpec, ...]:
        """返回当前用户可执行的文档声明动作。"""

        granted = frozenset(str(item) for item in permissions if str(item or "").strip())
        return tuple(
            action
            for action in document.actions
            if _permission_grants(action.required_permissions, granted, is_superuser)
        )

    def search(
        self,
        query: str,
        *,
        language: str = "zh-CN",
        permissions: Iterable[str] = (),
        is_superuser: bool = False,
        limit: int = 5,
    ) -> tuple[HelpSearchResult, ...]:
        """按关键词、语言和用户权限返回帮助文档。"""

        normalized_query = _normalize_text(query)
        query_tokens = _tokenize(normalized_query)
        if not normalized_query or not query_tokens:
            return ()
        granted = frozenset(str(item) for item in permissions if str(item or "").strip())
        scored: list[HelpSearchResult] = []
        for document in self.list_documents(permissions=granted, is_superuser=is_superuser):
            score = self._score_document(document, normalized_query, query_tokens)
            if score <= 0:
                continue
            visible_actions = tuple(
                action
                for action in document.actions
                if _permission_grants(action.required_permissions, granted, is_superuser)
            )
            scored.append(HelpSearchResult(
                document=document,
                score=score * _language_weight(document.language, language),
                excerpt=_build_excerpt(document, query_tokens),
                actions=visible_actions,
            ))
        scored.sort(key=lambda item: (-item.score, item.document.owner_id, item.document.document_id))
        deduplicated: dict[tuple[str, str, str], HelpSearchResult] = {}
        for result in scored:
            key = (
                result.document.owner_kind,
                result.document.owner_id,
                result.document.document_id,
            )
            deduplicated.setdefault(key, result)
        return tuple(deduplicated.values())[:max(1, min(int(limit), 10))]

    @staticmethod
    def _score_document(
        document: HelpDocumentSpec,
        normalized_query: str,
        query_tokens: tuple[str, ...],
    ) -> float:
        """按标题、标签、摘要和正文的权重计算稳定分数。"""

        title = _normalize_text(document.title)
        summary = _normalize_text(document.summary)
        tags = _normalize_text(" ".join(document.tags))
        content = _normalize_text(document.content)
        score = 0.0
        if normalized_query in title:
            score += 20.0
        if normalized_query in summary:
            score += 10.0
        if normalized_query in content:
            score += 6.0
        for token in query_tokens:
            if token in title:
                score += 8.0
            if token in tags:
                score += 6.0
            if token in summary:
                score += 4.0
            if token in content:
                score += 1.0
        return score


default_help_registry = HelpRegistry()
