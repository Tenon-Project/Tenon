"""StoragePort — 插件数据存储接口"""
from __future__ import annotations

from dataclasses import dataclass
from typing import IO, List, Protocol, Tuple


PLUGIN_NAMESPACE_PREFIX = "plugin/"


class StorageQuotaExceededError(PermissionError):
    """插件存储配额超限时抛出。"""

    pass


def build_plugin_namespace(plugin_id: str) -> str:
    """构造插件对象存储命名空间前缀。

    Args:
        plugin_id: 插件 ID，允许带首尾空白与斜杠。

    Returns:
        形如 ``plugin/<plugin_id>/`` 的命名空间前缀。

    Raises:
        ValueError: plugin_id 去除空白与斜杠后为空。
    """
    plugin_id = str(plugin_id or "").strip().strip("/")
    if not plugin_id:
        raise ValueError("plugin_id 不能为空")
    return f"{PLUGIN_NAMESPACE_PREFIX}{plugin_id}/"


@dataclass(frozen=True)
class StorageQuotaConfig:
    """插件存储配额与内容约束配置。"""

    bucket_quota_bytes: int | None
    max_object_bytes: int
    allowed_content_types: Tuple[str, ...]
    retention_days: int

    @staticmethod
    def parse_bucket_quota(storage: dict) -> int | None:
        """仅省略字段表示不限制总容量；显式值必须为正整数。"""
        if "bucket_quota_bytes" not in storage:
            return None
        value = storage["bucket_quota_bytes"]
        if type(value) is not int or value <= 0:
            raise ValueError("bucket_quota_bytes 必须为正整数")
        return value

    def __post_init__(self):
        """校验配额各字段为正数且相互不冲突。"""
        if self.bucket_quota_bytes is not None and (type(self.bucket_quota_bytes) is not int or self.bucket_quota_bytes <= 0):
            raise ValueError("bucket_quota_bytes 必须为正数")
        if self.max_object_bytes <= 0:
            raise ValueError("max_object_bytes 必须为正数")
        if self.bucket_quota_bytes is not None and self.max_object_bytes > self.bucket_quota_bytes:
            raise ValueError("max_object_bytes 不能超过 bucket_quota_bytes")
        if not self.allowed_content_types:
            raise ValueError("allowed_content_types 不能为空")
        if self.retention_days <= 0:
            raise ValueError("retention_days 必须为正数")


@dataclass(frozen=True)
class ComposeSourceSpec:
    """分片合并上传的单个源分片描述。"""

    key: str
    size_bytes: int

    def __post_init__(self):
        """校验源分片 key 非空且大小非负。"""
        if not str(self.key or "").strip():
            raise ValueError("ComposeSourceSpec.key 不能为空")
        if self.size_bytes < 0:
            raise ValueError("ComposeSourceSpec.size_bytes 必须非负")


@dataclass(frozen=True)
class PresignedPutSpec:
    """预签名 PUT 上传的单个对象规格。"""

    key: str
    content_type: str
    max_size_bytes: int

    def __post_init__(self):
        """校验 key、content_type 类型正确且大小上限为正整数。"""
        if type(self.key) is not str or not self.key or type(self.content_type) is not str:
            raise ValueError('上传对象参数无效')
        if type(self.max_size_bytes) is not int or self.max_size_bytes <= 0:
            raise ValueError('上传对象大小必须为正整数')


@dataclass(frozen=True)
class PresignedPutResult:
    """预签名 PUT 上传的签发结果。"""

    url: str
    headers: Tuple[Tuple[str, str], ...]
    fields: Tuple[Tuple[str, str], ...]
    expires_at: int
    object_key: str
    max_size_bytes: int
    content_type: str

    def __post_init__(self):
        """校验 object_key 位于 plugin/ 命名空间且大小上限为正数。"""
        if not str(self.object_key or "").startswith(PLUGIN_NAMESPACE_PREFIX):
            raise ValueError("object_key 必须位于 plugin/ 命名空间")
        if self.max_size_bytes <= 0:
            raise ValueError("max_size_bytes 必须为正数")


@dataclass(frozen=True)
class TemporaryCredentialsResult:
    """插件临时对象存储凭据（STS 风格）签发结果。"""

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
        """校验 prefix 位于 plugin/ 命名空间且临时凭据三元组完整。"""
        if not str(self.prefix or "").startswith(PLUGIN_NAMESPACE_PREFIX):
            raise ValueError("prefix 必须位于 plugin/ 命名空间")
        if not self.access_key or not self.secret_key or not self.session_token:
            raise ValueError("临时凭据不完整")


@dataclass(frozen=True)
class ObjectMetadata:
    """存储对象的元数据快照。"""

    key: str
    size_bytes: int
    content_type: str
    etag: str
    last_modified: object


@dataclass(frozen=True)
class ObjectListPage:
    """Recursive object metadata page; a non-null cursor means more keys remain."""

    items: Tuple[ObjectMetadata, ...]
    next_cursor: str | None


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
        """为单个对象签发预签名 PUT 上传凭据。"""
        ...

    def presigned_put_urls(self, plugin_id: str, specifications: tuple[PresignedPutSpec, ...], *, expires_seconds: int) -> tuple[PresignedPutResult, ...]:
        """批量签发预签名 PUT 上传凭据。"""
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
        """签发限定前缀与动作范围的临时对象存储凭据。"""
        ...

    def list_objects_page(
        self, plugin_id: str, prefix: str = "", *, cursor: str | None = None, limit: int = 1000,
    ) -> ObjectListPage:
        """Read one bounded authoritative object page."""
        ...

    def read_object(
        self,
        plugin_id: str,
        key: str,
        *,
        max_bytes: int | None = None,
    ) -> bytes:
        """读取插件命名空间下的对象内容，可限制最大字节数。"""
        ...
