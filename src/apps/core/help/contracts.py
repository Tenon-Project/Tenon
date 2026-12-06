"""帮助文档注册表使用的冻结契约。"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


HelpActionKind = Literal["navigate", "highlight", "focus"]
HelpOwnerKind = Literal["system", "plugin"]


@dataclass(frozen=True)
class HelpActionSpec:
    """描述一个经过宿主白名单校验的前端帮助动作。"""

    action_id: str
    kind: HelpActionKind
    label: str
    route: str = ""
    target: str = ""
    required_permissions: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可安全发送给前端的结构。"""

        return {
            "id": self.action_id,
            "kind": self.kind,
            "label": self.label,
            "route": self.route,
            "target": self.target,
        }


@dataclass(frozen=True)
class HelpGroupSpec:
    """描述系统文档中心中的一个权限感知分组。"""

    group_id: str
    owner_kind: HelpOwnerKind
    owner_id: str
    language: str
    title: str
    icon: str = "mdi-book-open-page-variant-outline"
    order: int = 500
    home_document_id: str = ""
    required_permissions: tuple[str, ...] = ()

    @property
    def registry_key(self) -> str:
        """返回包含所有者和语言的稳定分组键。"""

        return f"{self.owner_kind}:{self.owner_id}:{self.group_id}:{self.language}"

    def to_dict(self) -> dict[str, object]:
        """转换为文档中心可消费的结构。"""

        return {
            "id": self.group_id,
            "owner_kind": self.owner_kind,
            "owner_id": self.owner_id,
            "language": self.language,
            "title": self.title,
            "icon": self.icon,
            "order": self.order,
            "home_document_id": self.home_document_id,
        }


@dataclass(frozen=True)
class HelpDocumentSpec:
    """描述一个系统或插件拥有的帮助文档。"""

    document_id: str
    group_id: str
    owner_kind: HelpOwnerKind
    owner_id: str
    language: str
    title: str
    summary: str
    content: str
    tags: tuple[str, ...] = ()
    route: str = ""
    required_permissions: tuple[str, ...] = ()
    actions: tuple[HelpActionSpec, ...] = ()
    version: str = "1"
    content_hash: str = ""
    source_path: str = ""
    navigation_title: str = ""
    navigation_order: int = 500
    asset_paths: tuple[str, ...] = ()

    @property
    def registry_key(self) -> str:
        """返回包含所有者和语言的稳定注册键。"""

        return f"{self.owner_kind}:{self.owner_id}:{self.document_id}:{self.language}"


@dataclass(frozen=True)
class HelpSearchResult:
    """描述一次权限过滤后的帮助检索命中。"""

    document: HelpDocumentSpec
    score: float
    excerpt: str
    actions: tuple[HelpActionSpec, ...]

    def to_dict(self) -> dict[str, object]:
        """转换为 Agent 和前端消费的稳定字典。"""

        document = self.document
        return {
            "id": document.document_id,
            "group_id": document.group_id,
            "owner_kind": document.owner_kind,
            "owner_id": document.owner_id,
            "language": document.language,
            "title": document.title,
            "summary": document.summary,
            "excerpt": self.excerpt,
            "content": document.content[:6000],
            "route": document.route,
            "tags": list(document.tags),
            "version": document.version,
            "content_hash": document.content_hash,
            "navigation_title": document.navigation_title or document.title,
            "navigation_order": document.navigation_order,
            "score": round(self.score, 4),
            "actions": [action.to_dict() for action in self.actions],
        }
