"""审计 contract：写入路径的 frozen dataclass DTO。"""
from __future__ import annotations

from dataclasses import dataclass, field

from src.apps.core.contracts.modules import AuditCategory, AuditSeverity


@dataclass(frozen=True)
class AuditRecord:
    """审计写入记录，由 AuditPublisher 构造，由 audit subscriber 落库。

    action_id 驱动：从 ModuleManifestRegistry 的 AuditActionSpec 推导
    severity / sensitive / module_id / label_key / content_key。
    content 仅保留兼容快照；新 UI 应优先使用 content_key/content_params 或 payload。
    """

    # 分类与动作
    category: AuditCategory = "operation"
    action_id: str = ""
    action: str = ""
    module_id: str = ""
    module: str = ""

    # 内容与 i18n
    content: str = ""
    action_key: str = ""
    action_params: dict = field(default_factory=dict)
    module_key: str = ""
    module_params: dict = field(default_factory=dict)
    content_key: str = ""
    content_params: dict = field(default_factory=dict)

    # 操作者与上下文
    actor_id: int | None = None
    actor_snapshot: dict = field(default_factory=dict)
    ip: str = ""
    user_agent: str = ""
    request_id: str = ""

    # 关联对象快照
    node_snapshot: dict = field(default_factory=dict)
    group_snapshot: dict = field(default_factory=dict)
    plugin_snapshot: dict = field(default_factory=dict)

    # 元数据
    severity: AuditSeverity = "info"
    sensitive: bool = False
    level: int = 0
    filepath: str = ""
    session_action: int | None = None
    node_uuid: str = ""
    payload: dict = field(default_factory=dict)
    payload_schema_id: str = ""
    payload_schema_version: int = 0
    target_type: str = ""
    target_id: str = ""
    related_node_uuid: str = ""
    related_user_id: int | None = None


@dataclass(frozen=True)
class AuditEvent:
    """旧 contract，保留兼容。"""
    action: str
    module: str
    target: str = ""
    context: object | None = None
    metadata: dict | None = None
