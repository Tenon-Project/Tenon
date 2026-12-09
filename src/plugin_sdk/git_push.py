"""插件请求宿主签发短期 Git 推送 Grant 的公开契约。

插件在 ``plugin.yaml`` 声明 ``host.git.push`` 权限后，通过
``ctx.git_push.issue(...)`` / ``status(...)`` 使用。宿主只返回推送地址与
短期 Token；S3 凭据永远不下发插件或前端。
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass


def _require_non_empty_str(value: object, field_name: str, *, maximum: int) -> str:
    """校验非空字符串、长度与换行/空字节。"""
    if type(value) is not str or not value.strip():
        raise ValueError(f"{field_name} 必须是非空字符串")
    normalized = value.strip()
    if len(normalized) > maximum:
        raise ValueError(f"{field_name} 过长")
    if "\x00" in normalized or "\r" in normalized or "\n" in normalized:
        raise ValueError(f"{field_name} 含非法字符")
    return normalized


def _require_non_negative_int(value: object, field_name: str) -> int:
    """校验非负整数。"""
    if type(value) is not int or value < 0:
        raise ValueError(f"{field_name} 必须是非负整数")
    return value


def _normalize_scope(value: object) -> tuple[tuple[str, str], ...]:
    """把作用域映射/键值序列收敛为排序后的不可变键值对。"""
    if isinstance(value, Mapping):
        entries = tuple(value.items())
    elif type(value) in {list, tuple}:
        entries = tuple(value)
    else:
        raise ValueError("scope 必须是映射或 (key, value) 序列")
    normalized: list[tuple[str, str]] = []
    for entry in entries:
        if type(entry) not in {list, tuple} or len(entry) != 2:
            raise ValueError("scope 元素必须是 (key, value)")
        key = _require_non_empty_str(entry[0], "scope.key", maximum=64)
        item = _require_non_empty_str(entry[1], "scope.value", maximum=200)
        normalized.append((key, item))
    if len(normalized) > 16:
        raise ValueError("scope 字段过多")
    return tuple(sorted(normalized))


@dataclass(frozen=True, slots=True)
class GitPushIssueRequest:
    """签发短期 Git 推送 Grant 的请求。"""

    namespace: str
    resource_id: str
    repo: str
    object_key: str
    scope: Mapping[str, str] | tuple[tuple[str, str], ...]
    max_bytes: int = 0
    ttl_seconds: int = 0

    def __post_init__(self) -> None:
        """构造期校验全部字段，避免非法值穿透到宿主。"""
        _require_non_empty_str(self.namespace, "namespace", maximum=64)
        _require_non_empty_str(self.resource_id, "resource_id", maximum=128)
        _require_non_empty_str(self.repo, "repo", maximum=100)
        _require_non_empty_str(self.object_key, "object_key", maximum=500)
        _normalize_scope(self.scope)
        _require_non_negative_int(self.max_bytes, "max_bytes")
        if not 0 <= self.ttl_seconds <= 900:
            raise ValueError("ttl_seconds 必须在 0..900 之间")

    def frozen_scope(self) -> tuple[tuple[str, str], ...]:
        """返回归一化后的作用域。"""
        return _normalize_scope(self.scope)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "GitPushIssueRequest":
        """从宿主分发表的字典载荷构造并拒绝未知字段。"""
        allowed = {"namespace", "resource_id", "repo", "object_key", "scope", "max_bytes", "ttl_seconds"}
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            namespace=payload.get("namespace"),
            resource_id=payload.get("resource_id"),
            repo=payload.get("repo"),
            object_key=payload.get("object_key"),
            scope=payload.get("scope", {}),
            max_bytes=payload.get("max_bytes", 0),
            ttl_seconds=payload.get("ttl_seconds", 0),
        )


@dataclass(frozen=True, slots=True)
class GitPushStatusRequest:
    """查询某仓库推送状态的请求。"""

    namespace: str
    resource_id: str
    repo: str

    def __post_init__(self) -> None:
        """校验仓库路径。"""
        _require_non_empty_str(self.namespace, "namespace", maximum=64)
        _require_non_empty_str(self.resource_id, "resource_id", maximum=128)
        _require_non_empty_str(self.repo, "repo", maximum=100)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "GitPushStatusRequest":
        """从字典载荷构造并拒绝未知字段。"""
        unknown = set(payload.keys()) - {"namespace", "resource_id", "repo"}
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            namespace=payload.get("namespace"),
            resource_id=payload.get("resource_id"),
            repo=payload.get("repo"),
        )


__all__ = [
    "GitPushIssueRequest",
    "GitPushStatusRequest",
]
