"""沙箱插件可用的公开只读 S3 清单契约。

宿主只返回聚合计数；对象键、上传标识符与凭据材料
绝不越过此 Port 边界。
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Protocol
from urllib.parse import unquote, urlsplit


_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")
_BUCKET_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{1,61}[a-z0-9])?$")
_REGION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
MAX_PREFIX_BYTES = 1024
MAX_INVENTORY_PAGES = 64
MAX_INVENTORY_ITEMS = 100_000


def _required_name(value: object, field_name: str) -> str:
    """校验字段为合规名称字符集并返回去空白结果。"""
    normalized = str(value or "").strip()
    if not _NAME_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} is invalid")
    return normalized


def _bucket_name(value: object) -> str:
    """校验 bucket 名符合 S3 命名规则（长度、字符、防穿越）。"""
    normalized = str(value or "").strip()
    if (
        not _BUCKET_RE.fullmatch(normalized)
        or not 3 <= len(normalized) <= 63
        or ".." in normalized
        or normalized.startswith("xn--")
    ):
        raise ValueError("bucket is invalid")
    return normalized


def _region(value: object) -> str:
    """校验 region 标识字符合规。"""
    normalized = str(value or "").strip()
    if not _REGION_RE.fullmatch(normalized):
        raise ValueError("region is invalid")
    return normalized


def _secret_ref(plugin_id: str, value: object) -> str:
    """校验 secret_ref 为当前插件自身的合法 Secret 引用。"""
    normalized = str(value or "").strip()
    parsed = urlsplit(normalized)
    parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
    if (
        parsed.scheme != "plugin-secret"
        or parsed.netloc != plugin_id
        or len(parts) != 2
        or parsed.query
        or parsed.fragment
        or any(not _NAME_RE.fullmatch(part) for part in parts)
    ):
        raise ValueError("secret_ref is invalid or belongs to another plugin")
    return normalized


def _prefix(value: object) -> str:
    """校验前缀为无控制字符、不超字节上限的合法 UTF-8 字符串。"""
    if type(value) is not str:
        raise TypeError("prefix must be a string")
    if "\x00" in value or "\r" in value or "\n" in value:
        raise ValueError("prefix contains control characters")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("prefix must be valid UTF-8") from exc
    if len(encoded) > MAX_PREFIX_BYTES:
        raise ValueError(f"prefix must not exceed {MAX_PREFIX_BYTES} UTF-8 bytes")
    return value


def _bounded_integer(value: object, field_name: str, maximum: int) -> int:
    """校验字段为 1..maximum 范围内的整数。"""
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{field_name} must be between 1 and {maximum}")
    return value


def _counter(value: object, field_name: str) -> int:
    """校验字段为非负整数计数。"""
    if type(value) is not int or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


@dataclass(frozen=True, slots=True)
class S3InventoryReadRequest:
    """请求一次完整、按前缀限定的清单快照。"""

    plugin_id: str
    egress: str
    bucket: str
    region: str
    secret_ref: str
    prefix: str = field(default="", repr=False)
    max_pages: int = 32
    max_items: int = 10_000

    def __post_init__(self) -> None:
        """构造期校验各字段合法性与归属。"""
        plugin_id = _required_name(self.plugin_id, "plugin_id")
        if plugin_id != self.plugin_id:
            raise ValueError("plugin_id must not contain surrounding whitespace")
        _required_name(self.egress, "egress")
        _bucket_name(self.bucket)
        _region(self.region)
        _secret_ref(plugin_id, self.secret_ref)
        _prefix(self.prefix)
        _bounded_integer(self.max_pages, "max_pages", MAX_INVENTORY_PAGES)
        _bounded_integer(self.max_items, "max_items", MAX_INVENTORY_ITEMS)


@dataclass(frozen=True, slots=True)
class S3InventorySnapshot:
    """宿主 S3 清单 Port 返回的完整聚合快照。

    ``accounted_bytes`` 是 S3 载荷口径（全部数据版本字节加上
    未完成分段的段字节），不是后端文件系统的物理用量。
    """

    versioning_status: str
    object_count: int
    current_object_bytes: int
    version_count: int
    version_bytes: int
    delete_marker_count: int
    multipart_upload_count: int
    multipart_part_count: int
    multipart_bytes: int
    accounted_bytes: int
    request_count: int

    def __post_init__(self) -> None:
        """构造期校验版本化状态、计数非负及计账口径一致。"""
        if self.versioning_status not in {"enabled", "suspended", "disabled"}:
            raise ValueError("versioning_status is invalid")
        for field_name, value in (
            ("object_count", self.object_count),
            ("current_object_bytes", self.current_object_bytes),
            ("version_count", self.version_count),
            ("version_bytes", self.version_bytes),
            ("delete_marker_count", self.delete_marker_count),
            ("multipart_upload_count", self.multipart_upload_count),
            ("multipart_part_count", self.multipart_part_count),
            ("multipart_bytes", self.multipart_bytes),
            ("accounted_bytes", self.accounted_bytes),
            ("request_count", self.request_count),
        ):
            _counter(value, field_name)
        if self.accounted_bytes != self.version_bytes + self.multipart_bytes:
            raise ValueError("accounted_bytes must equal version_bytes plus multipart_bytes")


class S3InventoryPort(Protocol):
    """宿主实现的只读 S3 清单查询端口。"""

    def read(self, request: S3InventoryReadRequest) -> S3InventorySnapshot:
        """按请求读取一次清单聚合快照。"""
        ...


__all__ = [
    "MAX_INVENTORY_ITEMS",
    "MAX_INVENTORY_PAGES",
    "MAX_PREFIX_BYTES",
    "S3InventoryPort",
    "S3InventoryReadRequest",
    "S3InventorySnapshot",
]
