"""插件请求宿主签发短期 SFTP 上传凭据的公开契约。

插件在 ``plugin.yaml`` 声明 ``host.sftp.upload`` 权限后，通过
``ctx.sftp.issue_upload(...)`` / ``revoke_upload(...)`` / ``status(...)`` 使用。
宿主只返回连接信息；S3 凭据只注入 SFTPGo Hook 响应。
"""
from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping


def _require_non_empty_str(value: object, field_name: str, *, maximum: int) -> str:
    """校验非空字符串及长度。"""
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
class SftpUploadIssueRequest:
    """签发临时 SFTP 上传凭据的请求。"""

    prefix: str
    scope: Mapping[str, str] | tuple[tuple[str, str], ...]
    max_total_bytes: int = 0
    max_files: int = 0
    public_host: str = ""
    ttl_seconds: int = 0

    def __post_init__(self) -> None:
        """校验前缀、作用域、配额与有效期各字段。"""
        # 冻结后仍在构造期校验；scope 立即转成不可变元组由调用方读取。
        _require_non_empty_str(self.prefix, "prefix", maximum=500)
        _normalize_scope(self.scope)
        _require_non_negative_int(self.max_total_bytes, "max_total_bytes")
        _require_non_negative_int(self.max_files, "max_files")
        if not 0 <= self.ttl_seconds <= 86400:
            raise ValueError("ttl_seconds 必须在 0..86400 之间")
        if self.public_host:
            _require_non_empty_str(self.public_host, "public_host", maximum=253)

    def frozen_scope(self) -> tuple[tuple[str, str], ...]:
        """返回归一化后的作用域。"""
        return _normalize_scope(self.scope)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "SftpUploadIssueRequest":
        """从宿主分发表的字典载荷构造并拒绝未知字段。"""
        allowed = {"prefix", "scope", "max_total_bytes", "max_files", "public_host", "ttl_seconds"}
        unknown = set(payload.keys()) - allowed
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(
            prefix=payload.get("prefix"),
            scope=payload.get("scope", {}),
            max_total_bytes=payload.get("max_total_bytes", 0),
            max_files=payload.get("max_files", 0),
            public_host=payload.get("public_host", ""),
            ttl_seconds=payload.get("ttl_seconds", 0),
        )


@dataclass(frozen=True, slots=True)
class SftpUploadRevokeRequest:
    """按插件对象前缀吊销当前活跃 SFTP 凭据的请求。"""

    prefix: str

    def __post_init__(self) -> None:
        """校验前缀。"""
        _require_non_empty_str(self.prefix, "prefix", maximum=500)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "SftpUploadRevokeRequest":
        """从字典载荷构造并拒绝未知字段。"""
        unknown = set(payload.keys()) - {"prefix"}
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(prefix=payload.get("prefix"))


@dataclass(frozen=True, slots=True)
class SftpUploadStatusRequest:
    """查询 SFTP 能力状态的请求。"""

    public_host: str = ""

    def __post_init__(self) -> None:
        """校验可选主机名。"""
        if self.public_host:
            _require_non_empty_str(self.public_host, "public_host", maximum=253)

    @classmethod
    def from_mapping(cls, payload: Mapping[str, object]) -> "SftpUploadStatusRequest":
        """从字典载荷构造并拒绝未知字段。"""
        unknown = set(payload.keys()) - {"public_host"}
        if unknown:
            raise ValueError(f"包含未知字段: {', '.join(sorted(unknown))}")
        return cls(public_host=payload.get("public_host", ""))


__all__ = [
    "SftpUploadIssueRequest",
    "SftpUploadRevokeRequest",
    "SftpUploadStatusRequest",
]
