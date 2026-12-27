"""资源作用域授权核心不可变类型定义。"""
from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import time as dt_time
from typing import Any, Literal

PrincipalType = Literal["user", "permission_group"]
ContextCondition = tuple[tuple[str, str], ...]
ScopeType = Literal["node", "node_group", "node_tag"]
EffectType = Literal["allow", "deny"]
DecisionSource = Literal[
    "super_admin",
    "disabled",
    "resource_grant",
    "owner_baseline",
    "global_lp",
    "default_deny",
]


@dataclass(frozen=True)
class CompiledGrant:
    """从数据库加载的轻量资源授权条目（用于单资源 O(1) 裁决与 SQL 下推构造）。"""

    grant_id: str
    principal_type: PrincipalType
    principal_id: int
    scope_type: ScopeType
    scope_id: str
    effect: EffectType
    role_template_key: str = ""
    role_scope_kind: str = ""
    implied_node_role_key: str = ""
    permission_codes: tuple[str, ...] = ()
    schedule_enabled: bool = False
    weekdays: int = 127
    start_time: dt_time | None = None
    end_time: dt_time | None = None
    expires_at_ts: float | None = None
    note: str = ""


@dataclass(frozen=True)
class ScopedGroupBinding:
    """权限组在特定上下文组合下的生效绑定；``contexts`` 为空表示全局无条件生效。"""

    contexts: ContextCondition
    group_ids: frozenset[int]


@dataclass(frozen=True)
class MembershipScope:
    """当前用户在全部上下文组合下可生效的权限组集合（含继承展开）。"""

    group_ids: tuple[int, ...] = ()
    group_weights: Mapping[int, int] = field(default_factory=dict)
    bindings: tuple[ScopedGroupBinding, ...] = ()

    def group_ids_for(self, target_contexts: Sequence[Mapping[str, str]]) -> tuple[int, ...]:
        """返回在给定目标上下文中生效的权限组 ID（空条件绑定恒生效）。"""
        from src.apps.permission_manager.engine.matcher import context_matches

        if not self.bindings:
            return ()
        queries = list(target_contexts) or [{}]
        active: set[int] = set()
        for binding in self.bindings:
            if not binding.contexts or any(context_matches(binding.contexts, query) for query in queries):
                active.update(binding.group_ids)
        return tuple(sorted(active))

    def conditions_for_group(self, group_id: int) -> tuple[ContextCondition, ...]:
        """返回某权限组的全部生效上下文条件；包含空条件表示全局无条件生效。"""
        return tuple(binding.contexts for binding in self.bindings if group_id in binding.group_ids)

    def conditions_by_group(self) -> dict[int, tuple[ContextCondition, ...]]:
        """返回 ``权限组 ID -> 生效上下文条件集合`` 映射。"""
        result: dict[int, tuple[ContextCondition, ...]] = {}
        for binding in self.bindings:
            for group_id in binding.group_ids:
                result.setdefault(group_id, ())
                result[group_id] += (binding.contexts,)
        return result


@dataclass(frozen=True)
class MatchedGrantTrace:
    """命中的资源授权溯源条目，供审计日志与前端权限模拟器展示。"""

    grant_id: str
    source: str  # "resource_grant" | "owner_baseline" | "global_lp"
    effect: EffectType
    scope_type: str  # "node" | "node_group" | "node_tag" | "global"
    scope_id: str
    principal_type: str  # "user" | "permission_group" | "owner" | "global"
    principal_id: int | None
    role_template_key: str
    matched_pattern: str
    scope_tier: int
    principal_tier: int
    group_weight: int
    match_specificity: int

    def to_dict(self) -> dict[str, Any]:
        """序列化为审计日志与前端权限模拟器使用的字典。"""
        return {
            "grantId": self.grant_id,
            "source": self.source,
            "effect": self.effect,
            "scopeType": self.scope_type,
            "scopeId": self.scope_id,
            "principalType": self.principal_type,
            "principalId": self.principal_id,
            "roleTemplateKey": self.role_template_key,
            "matchedPattern": self.matched_pattern,
            "scopeTier": self.scope_tier,
            "principalTier": self.principal_tier,
            "groupWeight": self.group_weight,
            "matchSpecificity": self.match_specificity,
        }


@dataclass(frozen=True)
class ResourceDecision:
    """针对某资源执行某权限动作的最终裁决结果。"""

    allowed: bool
    permission_code: str
    scope_type: str
    scope_id: str
    reason: DecisionSource
    matched_trace: MatchedGrantTrace | None = None
    overridden_traces: tuple[MatchedGrantTrace, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        """序列化为 API 响应使用的字典（含命中与被覆盖的溯源条目）。"""
        return {
            "allowed": self.allowed,
            "permissionCode": self.permission_code,
            "scopeType": self.scope_type,
            "scopeId": self.scope_id,
            "reason": self.reason,
            "matchedTrace": self.matched_trace.to_dict() if self.matched_trace else None,
            "overriddenTraces": [item.to_dict() for item in self.overridden_traces],
        }


@dataclass(frozen=True)
class EffectiveResourcePermissions:
    """单个节点或集群对当前用户的有效权限集合（供前端按需下发）。"""

    scope_type: str
    scope_id: str
    is_superuser: bool
    allowed_codes: tuple[str, ...]
    denied_codes: tuple[str, ...] = ()

    def has(self, code: str) -> bool:
        """判断是否拥有指定权限码（超管恒真）。"""
        if self.is_superuser:
            return True
        return code in self.allowed_codes

    def to_dict(self) -> dict[str, Any]:
        """序列化为前端按需下发的权限字典。"""
        return {
            "scopeType": self.scope_type,
            "scopeId": self.scope_id,
            "isSuperuser": self.is_superuser,
            "permissions": list(self.allowed_codes),
            "deniedPermissions": list(self.denied_codes),
        }
