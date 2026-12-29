"""外部归档安全导入到目标插件 CAS 命名空间的通用契约。"""
from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import PurePosixPath
from typing import Protocol
from urllib.parse import unquote, urlsplit


_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")
_AUTH_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]{0,31}$")


def _name(value: object, field_name: str) -> str:
    """校验标识符字段格式合法并返回去空白后的值。

    Raises:
        ValueError: 值不匹配 [A-Za-z0-9_.-] 字符集。
    """
    normalized = str(value or "").strip()
    if not _NAME_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} 格式非法")
    return normalized


def _positive_int(value: object, field_name: str) -> int:
    """校验字段为正整数。

    Raises:
        ValueError: 值为布尔、非整数或非正数。
    """
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{field_name} 必须是正整数")
    return value


def _prefix(value: object) -> str:
    """校验并规范化目标前缀为安全的相对 POSIX 路径。

    Raises:
        ValueError: 前缀为空、绝对路径或包含 ``..`` 穿越。
    """
    normalized = str(value or "").strip().strip("/")
    path = PurePosixPath(normalized)
    if not normalized or path.is_absolute() or ".." in path.parts:
        raise ValueError("target_prefix 格式非法")
    return path.as_posix()


def _download_url(value: object) -> str:
    """校验归档下载地址为不带凭据与片段的 http/https URL。

    Raises:
        ValueError: 协议、主机、凭据或片段不合规。
    """
    normalized = str(value or "").strip()
    parsed = urlsplit(normalized)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("download_url 格式非法")
    return normalized


@dataclass(slots=True)
class ExternalArchiveLeaseRequest:
    """外部归档导入租约申请：声明签发方、目标插件与导入限额。"""

    issuer_plugin_id: str
    caller_plugin_id: str
    target_plugin_id: str
    project_id: str
    egress: str
    target_prefix: str
    expires_at: int
    max_archive_bytes: int
    max_files: int
    max_single_file_bytes: int
    max_uncompressed_bytes: int
    max_compression_ratio: float
    lease_id: str = ""

    def __post_init__(self) -> None:
        """构造时校验各身份字段、限额与租约 ID，签发方必须等于目标插件。"""
        self.issuer_plugin_id = _name(self.issuer_plugin_id, "issuer_plugin_id")
        self.caller_plugin_id = _name(self.caller_plugin_id, "caller_plugin_id")
        self.target_plugin_id = _name(self.target_plugin_id, "target_plugin_id")
        self.project_id = _name(self.project_id, "project_id")
        self.egress = _name(self.egress, "egress")
        self.target_prefix = _prefix(self.target_prefix)
        if self.issuer_plugin_id != self.target_plugin_id:
            raise ValueError("issuer_plugin_id 必须等于 target_plugin_id")
        for value, field_name in (
            (self.expires_at, "expires_at"),
            (self.max_archive_bytes, "max_archive_bytes"),
            (self.max_files, "max_files"),
            (self.max_single_file_bytes, "max_single_file_bytes"),
            (self.max_uncompressed_bytes, "max_uncompressed_bytes"),
        ):
            _positive_int(value, field_name)
        if isinstance(self.max_compression_ratio, bool) or not isinstance(
            self.max_compression_ratio, (int, float)
        ) or self.max_compression_ratio <= 0:
            raise ValueError("max_compression_ratio 必须为正数")
        lease_id = str(self.lease_id or "").strip()
        if lease_id and not _NAME_RE.fullmatch(lease_id):
            raise ValueError("lease_id 格式非法")
        self.lease_id = lease_id


@dataclass(slots=True)
class ExternalArchiveLease:
    """已签发的归档导入租约：含访问令牌与过期时间。"""

    token: str
    lease_id: str
    caller_plugin_id: str
    target_plugin_id: str
    project_id: str
    expires_at: int


@dataclass(slots=True)
class ExternalArchiveImportRequest:
    """归档导入请求：凭租约令牌从下载地址拉取归档导入目标插件。"""

    caller_plugin_id: str
    lease_token: str
    download_url: str
    secret_ref: str = ""
    authorization_scheme: str = ""

    def __post_init__(self) -> None:
        """构造时校验租约令牌、下载地址与 secret_ref/authorization_scheme 配对。"""
        self.caller_plugin_id = _name(self.caller_plugin_id, "caller_plugin_id")
        token = str(self.lease_token or "").strip()
        if not token:
            raise ValueError("lease_token 必填")
        self.lease_token = token
        self.download_url = _download_url(self.download_url)
        secret_ref = str(self.secret_ref or "").strip()
        authorization_scheme = str(self.authorization_scheme or "").strip()
        if bool(secret_ref) != bool(authorization_scheme):
            raise ValueError("secret_ref 与 authorization_scheme 必须同时提供")
        if secret_ref:
            parsed = urlsplit(secret_ref)
            parts = tuple(unquote(part) for part in parsed.path.split("/") if part)
            if (
                parsed.scheme != "plugin-secret"
                or not parsed.netloc
                or len(parts) != 2
                or parsed.query
                or parsed.fragment
            ):
                raise ValueError("secret_ref 格式非法")
            _name(parsed.netloc, "secret_ref owner")
            _name(parts[0], "secret_ref namespace")
            _name(parts[1], "secret_ref key")
            if not _AUTH_SCHEME_RE.fullmatch(authorization_scheme):
                raise ValueError("authorization_scheme 格式非法")
        self.secret_ref = secret_ref
        self.authorization_scheme = authorization_scheme


@dataclass(slots=True)
class ImportedTreeEntry:
    """导入结果中的单个文件条目：路径、哈希、大小与对象键。"""

    path: str
    sha256: str
    size_bytes: int
    object_key: str


@dataclass(slots=True)
class ExternalArchiveImportResult:
    """归档导入结果：租约、内容哈希、文件条目与回执。"""

    lease_id: str
    content_hash: str
    total_size_bytes: int
    entries: tuple[ImportedTreeEntry, ...]
    created_blob_hashes: tuple[str, ...]
    receipt: str = ''


@dataclass(frozen=True, slots=True)
class ExternalArchiveResultVerification:
    """导入结果核验请求：按身份、回执与摘要复核导入结果归属。"""

    target_plugin_id: str
    caller_plugin_id: str
    project_id: str
    lease_id: str
    receipt: str
    entries_digest: str
    created_hashes_digest: str

    def __post_init__(self):
        """构造时校验身份字段、回执长度与 64 位十六进制摘要格式。"""
        for value in (self.target_plugin_id, self.caller_plugin_id, self.project_id, self.lease_id):
            _name(value, 'result identity')
        if not isinstance(self.receipt, str) or not 1 <= len(self.receipt) <= 8192:
            raise ValueError('receipt 格式非法')
        for value in (self.entries_digest, self.created_hashes_digest):
            if not isinstance(value, str) or not re.fullmatch(r'[0-9a-f]{64}', value):
                raise ValueError('result digest 格式非法')


class ExternalArchiveImportPort(Protocol):
    """外部归档安全导入的目标插件侧端口：租约签发、归档导入与结果校验。"""

    def issue_lease(self, request: ExternalArchiveLeaseRequest) -> ExternalArchiveLease:
        """按请求签发外部归档导入租约。"""
        ...

    def import_archive(self, request: ExternalArchiveImportRequest) -> ExternalArchiveImportResult:
        """在租约约束下导入归档并返回导入结果。"""
        ...

    def verify_result(self, request: ExternalArchiveResultVerification) -> bool:
        """按身份、回执与摘要核验导入结果归属。"""
        ...

    def discard_lease(self, lease: ExternalArchiveLease) -> None:
        """作废并释放指定租约。"""
        ...


__all__ = [
    "ExternalArchiveImportPort",
    "ExternalArchiveImportRequest",
    "ExternalArchiveImportResult",
    "ExternalArchiveResultVerification",
    "ExternalArchiveLease",
    "ExternalArchiveLeaseRequest",
    "ImportedTreeEntry",
]
