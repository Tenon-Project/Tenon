"""LuckPerms 架构权限解析引擎核心类型定义。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal

SourceType = Literal["user", "group", "super_admin", "default_deny", "disabled"]


@dataclass(frozen=True)
class CompiledMembership:
    """用户所属权限组的编译快照条目。"""

    group_id: int
    group_key: str
    group_name: str
    weight: int
    badge_color: str = ""
    builtin: bool = False
    contexts: tuple[tuple[str, str], ...] = ()
    expires_at_ts: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """将成员关系快照条目序列化为 JSON 兼容字典。

        Returns:
            编译后成员关系的字典表示。
        """
        return {
            "group_id": self.group_id,
            "group_key": self.group_key,
            "group_name": self.group_name,
            "weight": self.weight,
            "badge_color": self.badge_color,
            "builtin": self.builtin,
            "contexts": dict(self.contexts),
            "expires_at_ts": self.expires_at_ts,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CompiledMembership:
        """从字典反序列化 ``CompiledMembership`` 实例。

        Args:
            data: 序列化后的成员关系数据字典。

        Returns:
            还原后的 ``CompiledMembership`` 实例。
        """
        ctx = data.get("contexts") or {}
        return cls(
            group_id=int(data["group_id"]),
            group_key=str(data["group_key"]),
            group_name=str(data.get("group_name", "")),
            weight=int(data.get("weight", 0)),
            badge_color=str(data.get("badge_color", "")),
            builtin=bool(data.get("builtin", False)),
            contexts=tuple(sorted((str(k), str(v)) for k, v in ctx.items())),
            expires_at_ts=float(data["expires_at_ts"]) if data.get("expires_at_ts") is not None else None,
        )


@dataclass(frozen=True)
class CompiledRule:
    """归属于用户或继承权限组的编译后权限节点规则。"""

    node: str
    value: bool
    source_type: Literal["user", "group"]
    source_group_id: int | None = None
    source_group_key: str = ""
    source_group_name: str = ""
    weight: int = 0
    depth: int = 0
    inheritance_chain: tuple[str, ...] = ()
    contexts: tuple[tuple[str, str], ...] = ()
    expires_at_ts: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """将该规则序列化为 JSON 兼容字典。

        Returns:
            编译后规则的字典表示。
        """
        return {
            "node": self.node,
            "value": self.value,
            "source_type": self.source_type,
            "source_group_id": self.source_group_id,
            "source_group_key": self.source_group_key,
            "source_group_name": self.source_group_name,
            "weight": self.weight,
            "depth": self.depth,
            "inheritance_chain": list(self.inheritance_chain),
            "contexts": dict(self.contexts),
            "expires_at_ts": self.expires_at_ts,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> CompiledRule:
        """从字典反序列化 ``CompiledRule`` 实例。

        Args:
            data: 序列化后的规则数据字典。

        Returns:
            还原后的 ``CompiledRule`` 实例。
        """
        ctx = data.get("contexts") or {}
        return cls(
            node=str(data["node"]),
            value=bool(data["value"]),
            source_type="user" if data.get("source_type") == "user" else "group",
            source_group_id=int(data["source_group_id"]) if data.get("source_group_id") is not None else None,
            source_group_key=str(data.get("source_group_key", "")),
            source_group_name=str(data.get("source_group_name", "")),
            weight=int(data.get("weight", 0)),
            depth=int(data.get("depth", 0)),
            inheritance_chain=tuple(str(item) for item in (data.get("inheritance_chain") or ())),
            contexts=tuple(sorted((str(k), str(v)) for k, v in ctx.items())),
            expires_at_ts=float(data["expires_at_ts"]) if data.get("expires_at_ts") is not None else None,
        )


@dataclass(frozen=True)
class UserPermissionSnapshot:
    """用户或权限组的不可变编译权限快照。"""

    user_id: int
    is_superuser: bool = False
    max_weight: int = 0
    memberships: tuple[CompiledMembership, ...] = ()
    rules: tuple[CompiledRule, ...] = ()
    earliest_expiry_ts: float | None = None
    inherited_group_ids: tuple[int, ...] = ()

    @property
    def group_ids(self) -> tuple[int, ...]:
        """返回快照中排序去重后的直属权限组 ID 元组。

        Returns:
            排序后的直属权限组 ID 元组。
        """
        return tuple(sorted({m.group_id for m in self.memberships}))

    @property
    def group_keys(self) -> tuple[str, ...]:
        """返回快照中排序去重后的直属权限组键元组。

        Returns:
            排序后的直属权限组键元组。
        """
        return tuple(sorted({m.group_key for m in self.memberships}))

    def to_dict(self) -> dict[str, Any]:
        """将该快照序列化为 JSON 兼容字典。

        Returns:
            权限快照的字典表示。
        """
        return {
            "user_id": self.user_id,
            "is_superuser": self.is_superuser,
            "max_weight": self.max_weight,
            "memberships": [m.to_dict() for m in self.memberships],
            "rules": [r.to_dict() for r in self.rules],
            "earliest_expiry_ts": self.earliest_expiry_ts,
            "inherited_group_ids": list(self.inherited_group_ids),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> UserPermissionSnapshot:
        """从字典反序列化 ``UserPermissionSnapshot`` 实例。

        Args:
            data: 序列化后的快照数据字典。

        Returns:
            还原后的 ``UserPermissionSnapshot`` 实例。
        """
        memberships = tuple(CompiledMembership.from_dict(m) for m in (data.get("memberships") or ()))
        raw_inherited = data.get("inherited_group_ids")
        if raw_inherited is None:
            inherited = tuple(sorted({m.group_id for m in memberships}))
        else:
            inherited = tuple(sorted({int(gid) for gid in raw_inherited}))
        return cls(
            user_id=int(data.get("user_id", 0)),
            is_superuser=bool(data.get("is_superuser", False)),
            max_weight=int(data.get("max_weight", 0)),
            memberships=memberships,
            rules=tuple(CompiledRule.from_dict(r) for r in (data.get("rules") or ())),
            earliest_expiry_ts=float(data["earliest_expiry_ts"]) if data.get("earliest_expiry_ts") is not None else None,
            inherited_group_ids=inherited,
        )


@dataclass(frozen=True)
class MatchedRuleTrace:
    """单条命中待查权限规则的溯源元数据。"""

    node: str
    value: bool
    source_type: Literal["user", "group"]
    source_group_key: str
    source_group_name: str
    weight: int
    depth: int
    inheritance_chain: tuple[str, ...]
    contexts: tuple[tuple[str, str], ...]
    node_specificity: int
    ctx_specificity: int
    expires_at_ts: float | None = None

    def to_dict(self) -> dict[str, Any]:
        """将该命中规则溯源序列化为面向接口的驼峰字典。

        Returns:
            描述命中规则及其特异度指标的字典。
        """
        return {
            "node": self.node,
            "value": self.value,
            "sourceType": self.source_type,
            "sourceGroupKey": self.source_group_key,
            "sourceGroupName": self.source_group_name,
            "weight": self.weight,
            "depth": self.depth,
            "inheritanceChain": list(self.inheritance_chain),
            "contexts": dict(self.contexts),
            "nodeSpecificity": self.node_specificity,
            "contextSpecificity": self.ctx_specificity,
            "expiresAtTs": self.expires_at_ts,
        }


@dataclass(frozen=True)
class PermissionDecision:
    """包含胜出规则与被覆盖规则溯源信息的最终权限裁决结果。"""

    allowed: bool
    code: str
    value: bool | None
    reason: SourceType
    matched_rule: MatchedRuleTrace | None = None
    overridden_rules: tuple[MatchedRuleTrace, ...] = ()
    query_contexts: tuple[tuple[str, str], ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """将该权限裁决序列化为面向接口的驼峰字典。

        Returns:
            包含裁决结果与规则溯源链的字典。
        """
        return {
            "allowed": self.allowed,
            "code": self.code,
            "value": self.value,
            "reason": self.reason,
            "matchedRule": self.matched_rule.to_dict() if self.matched_rule else None,
            "overriddenRules": [item.to_dict() for item in self.overridden_rules],
            "queryContexts": dict(self.query_contexts),
        }
