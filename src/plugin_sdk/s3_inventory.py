"""Public read-only S3 inventory contract for sandboxed plugins.

The host returns aggregate counters only. Object keys, upload identifiers, and
credential material never cross this Port boundary.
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
    normalized = str(value or "").strip()
    if not _NAME_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} is invalid")
    return normalized


def _bucket_name(value: object) -> str:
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
    normalized = str(value or "").strip()
    if not _REGION_RE.fullmatch(normalized):
        raise ValueError("region is invalid")
    return normalized


def _secret_ref(plugin_id: str, value: object) -> str:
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
    if type(value) is not int or not 1 <= value <= maximum:
        raise ValueError(f"{field_name} must be between 1 and {maximum}")
    return value


def _counter(value: object, field_name: str) -> int:
    if type(value) is not int or value < 0:
        raise ValueError(f"{field_name} must be a non-negative integer")
    return value


@dataclass(frozen=True, slots=True)
class S3InventoryReadRequest:
    """Request one complete, prefix-scoped inventory snapshot."""

    plugin_id: str
    egress: str
    bucket: str
    region: str
    secret_ref: str
    prefix: str = field(default="", repr=False)
    max_pages: int = 32
    max_items: int = 10_000

    def __post_init__(self) -> None:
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
    """Complete aggregate snapshot returned by the host S3 inventory Port.

    ``accounted_bytes`` is S3 payload accounting (all data-version bytes plus
    incomplete multipart part bytes), not backend filesystem physical usage.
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
    def read(self, request: S3InventoryReadRequest) -> S3InventorySnapshot:
        ...


__all__ = [
    "MAX_INVENTORY_ITEMS",
    "MAX_INVENTORY_PAGES",
    "MAX_PREFIX_BYTES",
    "S3InventoryPort",
    "S3InventoryReadRequest",
    "S3InventorySnapshot",
]
