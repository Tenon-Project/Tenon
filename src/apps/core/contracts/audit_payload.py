"""审计扩展载荷契约。

各业务模块和插件通过这些冻结 dataclass 声明审计 payload 的字段、
列表列和详情渲染器；core registry 只负责聚合与校验，不承载业务语义。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


AuditPayloadFieldType = Literal[
    "str",
    "int",
    "float",
    "bool",
    "json",
    "datetime",
    "node_uuid",
    "user_id",
    "group_id",
    "plugin_id",
]


@dataclass(frozen=True)
class AuditPayloadField:
    """审计 payload 字段声明。"""

    name: str
    type: AuditPayloadFieldType
    label_key: str
    redact: bool = False
    indexable: bool = False
    pii: bool = False
    enum: tuple[str, ...] = ()


@dataclass(frozen=True)
class AuditListColumn:
    """审计列表扩展列声明。"""

    key: str
    label_key: str
    width: int = 120
    component: str = ""
    sortable: bool = False
    filterable: bool = False


@dataclass(frozen=True)
class AuditPayloadSchema:
    """审计 payload schema 声明。

    schema_id 需要全局唯一，version 用于前端缓存与后续兼容迁移。
    """

    schema_id: str
    version: int
    fields: tuple[AuditPayloadField, ...] = ()
    list_columns: tuple[AuditListColumn, ...] = ()
    detail_component: str = ""
    list_component: str = ""
