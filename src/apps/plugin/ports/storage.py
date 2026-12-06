"""StoragePort — 插件数据存储接口"""
from __future__ import annotations

from dataclasses import dataclass
from typing import IO, List, Protocol, Tuple


PLUGIN_NAMESPACE_PREFIX = "plugin/"


class StorageQuotaExceededError(PermissionError):
    pass


def build_plugin_namespace(plugin_id: str) -> str:
    plugin_id = str(plugin_id or "").strip().strip("/")
    if not plugin_id:
        raise ValueError("plugin_id 不能为空")
    return f"{PLUGIN_NAMESPACE_PREFIX}{plugin_id}/"


@dataclass(frozen=True)
class StorageQuotaConfig:
    bucket_quota_bytes: int
    max_object_bytes: int
    allowed_content_types: Tuple[str, ...]
    retention_days: int

    def __post_init__(self):
        if self.bucket_quota_bytes <= 0:
            raise ValueError("bucket_quota_bytes 必须为正数")
        if self.max_object_bytes <= 0:
            raise ValueError("max_object_bytes 必须为正数")
        if self.max_object_bytes > self.bucket_quota_bytes:
            raise ValueError("max_object_bytes 不能超过 bucket_quota_bytes")
        if not self.allowed_content_types:
            raise ValueError("allowed_content_types 不能为空")
        if self.retention_days <= 0:
            raise ValueError("retention_days 必须为正数")


@dataclass(frozen=True)
class ComposeSourceSpec:
    key: str
    size_bytes: int

    def __post_init__(self):
        if not str(self.key or "").strip():
            raise ValueError("ComposeSourceSpec.key 不能为空")
        if self.size_bytes < 0:
            raise ValueError("ComposeSourceSpec.size_bytes 必须非负")


@dataclass(frozen=True)
class PresignedPutSpec:
    key: str
    content_type: str
    max_size_bytes: int

    def __post_init__(self):
        if type(self.key) is not str or not self.key or type(self.content_type) is not str:
            raise ValueError('上传对象参数无效')
        if type(self.max_size_bytes) is not int or self.max_size_bytes <= 0:
            raise ValueError('上传对象大小必须为正整数')


@dataclass(frozen=True)
class PresignedPutResult:
    url: str
    headers: Tuple[Tuple[str, str], ...]
    fields: Tuple[Tuple[str, str], ...]
    expires_at: int
    object_key: str
    max_size_bytes: int
    content_type: str

    def __post_init__(self):
        if not str(self.object_key or "").startswith(PLUGIN_NAMESPACE_PREFIX):
            raise ValueError("object_key 必须位于 plugin/ 命名空间")
        if self.max_size_bytes <= 0:
            raise ValueError("max_size_bytes 必须为正数")


@dataclass(frozen=True)
class TemporaryCredentialsResult:
    endpoint: str
    bucket: str
    prefix: str
    access_key: str
    secret_key: str
    session_token: str
    expiration: str
    expires_at: int
    actions: Tuple[str, ...]

    def __post_init__(self):
        if not str(self.prefix or "").startswith(PLUGIN_NAMESPACE_PREFIX):
            raise ValueError("prefix 必须位于 plugin/ 命名空间")
        if not self.access_key or not self.secret_key or not self.session_token:
            raise ValueError("临时凭据不完整")


@dataclass(frozen=True)
class ObjectMetadata:
    key: str
    size_bytes: int
    content_type: str
    etag: str
    last_modified: object


class StoragePort(Protocol):
    """插件数据存储接口（文件系统隔离）"""

    def open_data_file(self, path: str, mode: str = 'r') -> IO:
        """打开插件数据目录中的文件"""
        ...

    def list_data_dir(self, path: str = '.') -> List[str]:
        """列出插件数据目录中的文件"""
        ...

    def data_path(self, *parts: str) -> str:
        """获取插件数据目录中的绝对路径"""
        ...

    def ensure_data_dir(self, path: str = '.') -> str:
        """确保插件数据目录存在，返回路径"""
        ...

    def presigned_put_url(
        self,
        plugin_id: str,
        key: str,
        *,
        expires_seconds: int,
        content_type: str,
        max_size_bytes: int,
    ) -> PresignedPutResult:
        ...

    def presigned_put_urls(self, plugin_id: str, specifications: tuple[PresignedPutSpec, ...], *, expires_seconds: int) -> tuple[PresignedPutResult, ...]:
        ...

    def temporary_credentials(
        self,
        plugin_id: str,
        prefix: str,
        *,
        expires_seconds: int,
        content_type: str,
        max_size_bytes: int,
        actions: Tuple[str, ...] = (),
    ) -> TemporaryCredentialsResult:
        ...

    def read_object(
        self,
        plugin_id: str,
        key: str,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        ...
