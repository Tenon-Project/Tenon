"""boto3 S3 Multipart Upload 的流式 bundle 写入器。"""
from __future__ import annotations

import asyncio
import hashlib
from dataclasses import dataclass, field
from typing import Any, Callable

from django.conf import settings

from src.apps.plugin.core.git_push_gateway.bundle import BundleResult
from src.util.logger import Log


@dataclass(frozen=True, slots=True)
class S3GatewayConfig:
    """数据面写 S3 所需的最小配置。"""

    endpoint_url: str
    access_key: str
    secret_key: str
    bucket: str


def s3_gateway_config() -> S3GatewayConfig:
    """从 ``settings.S3`` 构造 boto3 客户端配置。

    Raises:
        RuntimeError: S3 未配置或缺少访问凭据。
    """
    config = settings.S3
    endpoint = str(config.get("ENDPOINT") or "").strip()
    if not endpoint:
        raise RuntimeError("S3_ENDPOINT 未配置")
    if not endpoint.startswith(("http://", "https://")):
        scheme = "https" if bool(config.get("SECURE")) else "http"
        endpoint = f"{scheme}://{endpoint}"
    access_key = str(config.get("ACCESS_KEY") or "")
    secret_key = str(config.get("SECRET_KEY") or "")
    bucket = str(config.get("BUCKET") or "")
    if not access_key or not secret_key or not bucket:
        raise RuntimeError("S3 访问凭据或 bucket 未配置")
    return S3GatewayConfig(
        endpoint_url=endpoint,
        access_key=access_key,
        secret_key=secret_key,
        bucket=bucket,
    )


def build_boto3_client(config: S3GatewayConfig):
    """构造 path-style、SigV4 的 boto3 S3 客户端。

    延迟导入 boto3/botocore，避免仅启动 Panel 控制面时强依赖数据面包。
    """
    try:
        import boto3
        from botocore.config import Config
    except ImportError as exc:
        raise RuntimeError("Git 数据面缺少 boto3 依赖") from exc
    return boto3.client(
        "s3",
        endpoint_url=config.endpoint_url,
        aws_access_key_id=config.access_key,
        aws_secret_access_key=config.secret_key,
        region_name="us-east-1",
        config=Config(
            signature_version="s3v4",
            s3={"addressing_style": "path"},
            connect_timeout=10,
            read_timeout=300,
            retries={"max_attempts": 3, "mode": "standard"},
        ),
    )


@dataclass
class S3MultipartBundleSink:
    """按块写入 S3 Multipart，内存上界约等于一个 part。

    Attributes:
        storage_key: 完整对象 key（``plugin/<plugin_id>/...``）。
        content_type: 对象 Content-Type。
        metadata: S3 用户元数据（ASCII）。
        part_size_bytes: 内存缓冲/分块大小。
        client_factory: 测试可注入的 boto3 客户端工厂。
    """

    storage_key: str
    content_type: str = "application/x-git-bundle"
    metadata: dict[str, str] = field(default_factory=dict)
    part_size_bytes: int = 16 * 1024 * 1024
    client_factory: Callable[[S3GatewayConfig], Any] = build_boto3_client

    _client: Any = field(default=None, init=False, repr=False)
    _upload_id: str = field(default="", init=False, repr=False)
    _parts: list[dict[str, object]] = field(default_factory=list, init=False, repr=False)
    _buffer: bytearray = field(default_factory=bytearray, init=False, repr=False)
    _sha256: Any = field(default_factory=hashlib.sha256, init=False, repr=False)
    _bytes_written: int = field(default=0, init=False)
    _completed: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        """校验 key 与分块边界。"""
        if not self.storage_key or ".." in self.storage_key.split("/"):
            raise ValueError("S3 对象 key 非法")
        if self.part_size_bytes <= 0:
            raise ValueError("part_size_bytes 必须为正整数")

    @property
    def bytes_written(self) -> int:
        """已写入 bundle 的字节数。"""
        return self._bytes_written

    async def start(self, *, ref: str, commit: str) -> None:
        """创建 multipart upload。"""
        if self._upload_id:
            raise RuntimeError("multipart upload 已启动")
        config = s3_gateway_config()
        self._client = await asyncio.to_thread(self.client_factory, config)
        metadata = dict(self.metadata)
        metadata.setdefault("git-ref", str(ref))
        metadata.setdefault("git-commit", str(commit))
        response = await asyncio.to_thread(
            self._client.create_multipart_upload,
            Bucket=config.bucket,
            Key=self.storage_key,
            ContentType=self.content_type,
            Metadata=metadata,
        )
        upload_id = str((response or {}).get("UploadId") or "")
        if not upload_id:
            raise RuntimeError("S3 未返回 UploadId")
        self._upload_id = upload_id

    async def write(self, data: bytes) -> None:
        """追加数据；达到分块大小时上传一个 part。"""
        if type(data) is not bytes:
            raise TypeError("bundle 写入必须是 bytes")
        if not data:
            return
        self._bytes_written += len(data)
        self._sha256.update(data)
        self._buffer.extend(data)
        while len(self._buffer) >= self.part_size_bytes:
            chunk = bytes(self._buffer[: self.part_size_bytes])
            del self._buffer[: self.part_size_bytes]
            await self._upload_part(chunk)

    async def _upload_part(self, data: bytes) -> None:
        """上传一个 part 并登记 ETag。"""
        if not self._client or not self._upload_id:
            raise RuntimeError("multipart upload 未启动")
        config = s3_gateway_config()
        part_number = len(self._parts) + 1
        response = await asyncio.to_thread(
            self._client.upload_part,
            Bucket=config.bucket,
            Key=self.storage_key,
            UploadId=self._upload_id,
            PartNumber=part_number,
            Body=data,
        )
        etag = str((response or {}).get("ETag") or "")
        if not etag:
            raise RuntimeError("S3 未返回 part ETag")
        self._parts.append({"ETag": etag, "PartNumber": part_number})

    async def finish(self) -> BundleResult:
        """上传末块并完成 multipart upload。"""
        if not self._client or not self._upload_id:
            raise RuntimeError("multipart upload 未启动")
        if self._buffer:
            chunk = bytes(self._buffer)
            self._buffer.clear()
            await self._upload_part(chunk)
        if not self._parts:
            raise RuntimeError("bundle 不包含任何数据")
        config = s3_gateway_config()
        await asyncio.to_thread(
            self._client.complete_multipart_upload,
            Bucket=config.bucket,
            Key=self.storage_key,
            UploadId=self._upload_id,
            MultipartUpload={"Parts": list(self._parts)},
        )
        self._completed = True
        return BundleResult(size_bytes=self._bytes_written, sha256=self._sha256.hexdigest())

    async def abort(self) -> None:
        """中止 multipart upload 并清理未完成分片（best-effort）。"""
        if self._completed or not self._client or not self._upload_id:
            return
        try:
            config = s3_gateway_config()
            await asyncio.shield(asyncio.to_thread(
                self._client.abort_multipart_upload,
                Bucket=config.bucket,
                Key=self.storage_key,
                UploadId=self._upload_id,
            ))
        except Exception as exc:  # noqa: BLE001 - abort 失败只能告警，不能掩盖原始错误
            Log.warning(
                f"[git-gateway] abort multipart 失败 key={self.storage_key}: {type(exc).__name__}: {exc}"
            )


__all__ = [
    "S3GatewayConfig",
    "S3MultipartBundleSink",
    "build_boto3_client",
    "s3_gateway_config",
]
