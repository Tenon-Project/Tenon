"""Git 推送数据面的静态边界与启动配置。"""
from __future__ import annotations

import re
from dataclasses import dataclass

from django.conf import settings

#: 单次 multipart 分块大小；S3 非末块最小 5MiB，这里取 16MiB 降低请求数。
DEFAULT_PART_SIZE_BYTES = 16 * 1024 * 1024
MIN_PART_SIZE_BYTES = 8 * 1024 * 1024
MAX_PART_SIZE_BYTES = 16 * 1024 * 1024
#: 单个 bundle 的硬上限，与插件对象存储 max_object_bytes 默认值一致。
DEFAULT_MAX_BUNDLE_BYTES = 1024 * 1024 * 1024
#: pkt-line 头部总字节与命令条数上限，防止畸形请求撑大内存。
MAX_HEADER_BYTES = 1024 * 1024
MAX_COMMANDS = 16
#: 数据面全局并发上限（单进程）；超过后拒绝而不是排队占内存。
DEFAULT_MAX_CONCURRENT_PUSHES = 4

#: 仓库路径各段字符集。数据集场景中 resource_id 为 UUID、repo 为版本号。
NAMESPACE_RE = re.compile(r"^[a-z][a-z0-9_-]{2,63}$")
RESOURCE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
#: 推送 Token 是 ``secrets.token_urlsafe(32)``，只接受 URL-safe 字符。
TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{32,128}$")

#: Git Smart HTTP 路径：/git/<namespace>/<resource_id>/<repo>.git/<action>
GIT_PATH_RE = re.compile(
    r"^/git/(?P<namespace>[a-z][a-z0-9_-]{2,63})/"
    r"(?P<resource_id>[A-Za-z0-9][A-Za-z0-9._-]{0,127})/"
    r"(?P<repo>[A-Za-z0-9][A-Za-z0-9._-]{0,99})\.git/"
    r"(?P<action>info/refs|git-receive-pack)$"
)

BASIC_REALM = "Dataset Git Upload"
GIT_AGENT = "tenon-git-gateway/1"


@dataclass(frozen=True, slots=True)
class GatewaySettings:
    """数据面进程的监听与资源限制。

    Attributes:
        host: uvicorn 监听地址。
        port: uvicorn 监听端口。
        part_size_bytes: S3 multipart 分块大小。
        max_bundle_bytes: 单次 bundle 硬上限。
        max_concurrent_pushes: 单进程并发推送上限。
    """

    host: str
    port: int
    part_size_bytes: int
    max_bundle_bytes: int
    max_concurrent_pushes: int


def gateway_settings() -> GatewaySettings:
    """读取并校验 ``settings.GIT_GATEWAY``。

    Returns:
        经边界校验的数据面配置。

    Raises:
        ValueError: 分块大小、并发数或端口超出允许范围。
    """
    raw = settings.GIT_GATEWAY or {}
    host = str(raw.get("HOST") or "127.0.0.1").strip()
    port = int(raw.get("PORT") or 8011)
    part_size = int(raw.get("PART_SIZE_BYTES") or DEFAULT_PART_SIZE_BYTES)
    max_bundle = int(raw.get("MAX_BUNDLE_BYTES") or DEFAULT_MAX_BUNDLE_BYTES)
    max_concurrent = int(raw.get("MAX_CONCURRENT_PUSHES") or DEFAULT_MAX_CONCURRENT_PUSHES)
    if not 1 <= port <= 65535:
        raise ValueError("GIT_GATEWAY_PORT 必须在 1..65535 之间")
    if not MIN_PART_SIZE_BYTES <= part_size <= MAX_PART_SIZE_BYTES:
        raise ValueError(
            f"GIT_GATEWAY_PART_SIZE_BYTES 必须在 {MIN_PART_SIZE_BYTES}..{MAX_PART_SIZE_BYTES} 之间"
        )
    if not 1 <= max_bundle <= DEFAULT_MAX_BUNDLE_BYTES:
        raise ValueError("GIT_GATEWAY_MAX_BUNDLE_BYTES 必须在 1..1GiB 之间")
    if not 1 <= max_concurrent <= 64:
        raise ValueError("GIT_GATEWAY_MAX_CONCURRENT_PUSHES 必须在 1..64 之间")
    return GatewaySettings(
        host=host,
        port=port,
        part_size_bytes=part_size,
        max_bundle_bytes=max_bundle,
        max_concurrent_pushes=max_concurrent,
    )


__all__ = [
    "BASIC_REALM",
    "DEFAULT_MAX_BUNDLE_BYTES",
    "DEFAULT_MAX_CONCURRENT_PUSHES",
    "DEFAULT_PART_SIZE_BYTES",
    "GIT_AGENT",
    "GIT_PATH_RE",
    "GatewaySettings",
    "MAX_COMMANDS",
    "MAX_HEADER_BYTES",
    "NAMESPACE_RE",
    "REPO_RE",
    "RESOURCE_RE",
    "TOKEN_RE",
    "gateway_settings",
]
