"""安全拉取已登记 Simple 索引并发现其包下载地址。"""

from __future__ import annotations

import dataclasses
import time
from contextlib import nullcontext
from urllib.parse import urlsplit, urljoin

import httpx

from src.apps.core.validation.network_rules import SSRFBlockedError
from src.apps.package_proxy.models import Mirror
from src.apps.package_proxy.services import outbound
from src.apps.package_proxy.services.simple_index import (
    IndexFileEntry,
    ParsedProjectPage,
    SimpleIndexError,
    parse_project_page,
)

MAX_REDIRECTS = 3
MAX_FILE_ORIGINS = 64
MAX_INDEX_BODY_BYTES = 8 * 1024 * 1024
"""项目页响应体上限（Simple 页面远小于此；防异常页撑爆内存）。"""

REQUEST_TIMEOUT_SECONDS = 20.0
"""单次上游请求超时（连接 + 读取合计）。"""

RETRY_AFTER_CAP_SECONDS = 120.0
"""限流等待上限：超过视为上游暂时不可用而非排队等待。"""


class UpstreamError(RuntimeError):
    """上游访问失败：网络、TLS、重定向越权或限流。"""

    def __init__(self, reason: str, retry_after: float | None = None) -> None:
        """构造稳定业务错误。

        Args:
            reason: 稳定业务原因。
            retry_after: 限流要求的等待秒数（None 表示非限流失败）。
        """
        super().__init__(reason)
        self.reason = reason
        self.retry_after = retry_after


class PackageNotFound(UpstreamError):
    """上游明确缺包（404）：非源健康问题。"""


@dataclasses.dataclass(frozen=True)
class FetchResult:
    """一次成功的项目页获取。"""

    page: ParsedProjectPage
    elapsed_seconds: float
    final_url: str
    entries: tuple[IndexFileEntry, ...]


def fetch_project_page(
    mirror: Mirror,
    canonical_name: str,
    *,
    client: httpx.Client | None = None,
) -> FetchResult:
    """从镜像拉取并解析指定项目的 Simple 项目页。

    Args:
        mirror: 已登记镜像。
        canonical_name: PEP 503 规范包名。
        client: 可注入的 httpx 客户端（测试可控）；None 时自建。

    Returns:
        解析后的项目页与耗时事实。

    Raises:
        PackageNotFound: 上游 404。
        UpstreamError: 网络/TLS/重定向越权/响应超限/限流。
        SimpleIndexError: 响应体不是合法项目页（登录页/错误页/版本不兼容）。
    """
    url = _join_simple_url(mirror.index_url, canonical_name)
    try:
        mirror_origin = outbound.origin(mirror.index_url)
        current_url = url
        for hop in range(MAX_REDIRECTS + 1):
            target = outbound.resolve_pypi_hop(current_url, mirror.index_url, _host_set(mirror.group.index_hosts),
                                               private_origins=(mirror_origin,))
            started = time.monotonic()
            kwargs = {}
            if mirror.has_credentials and outbound.origin(current_url) == mirror_origin:
                from ..utils.crypto import decrypt_mirror_credentials
                kwargs["auth"] = decrypt_mirror_credentials(mirror.encrypted_credentials)
            with (nullcontext(client) if client is not None else outbound.mirror_client(
                target, mirror, timeout=REQUEST_TIMEOUT_SECONDS,
            )) as connection:
                with connection.stream("GET", current_url, follow_redirects=False, **kwargs) as response:
                    body = bytearray()
                    if response.status_code not in (301, 302, 303, 307, 308):
                        for block in response.iter_bytes(chunk_size=65536):
                            if len(body) + len(block) > MAX_INDEX_BODY_BYTES:
                                raise UpstreamError("项目页响应超过大小上限")
                            body.extend(block)
            if response.status_code in (301, 302, 303, 307, 308):
                if hop == MAX_REDIRECTS or not response.headers.get("location"):
                    raise UpstreamError("镜像重定向无效")
                current_url = urljoin(current_url, response.headers["location"])
                continue
            elapsed = time.monotonic() - started
            if response.status_code == 429:
                wait = _retry_after_seconds(response.headers.get("Retry-After"))
                if wait is not None and wait <= RETRY_AFTER_CAP_SECONDS:
                    raise UpstreamError("上游限流", retry_after=wait)
                raise UpstreamError("上游限流（等待超上限）")
            if response.status_code == 404:
                raise PackageNotFound(f"上游缺包: {canonical_name}")
            if response.status_code >= 400:
                raise UpstreamError(f"上游异常状态: {response.status_code}")
            page = parse_project_page(
                body.decode("utf-8", errors="replace"),
                content_type=response.headers.get("Content-Type", ""),
                final_url=str(response.url),
            )
            page = _safe_file_entries(page, mirror_origin)
            return FetchResult(
                page=page,
                elapsed_seconds=elapsed,
                final_url=str(response.url),
                entries=page.files,
            )
    except httpx.HTTPError as exc:
        raise UpstreamError(f"上游网络失败: {type(exc).__name__}") from exc
    except SSRFBlockedError as exc:
        raise UpstreamError("上游网络地址不安全") from exc


def _join_simple_url(index_url: str, canonical_name: str) -> str:
    """拼接项目页地址：镜像 index 去尾斜杠 + /<name>/。"""
    base = index_url.rstrip("/")
    return f"{base}/{canonical_name}/"


def _host_set(raw_hosts: list) -> set[str]:
    """把源组 host 白名单归一为 ``host[:port]`` 集合。"""
    hosts: set[str] = set()
    for entry in raw_hosts or []:
        parts = urlsplit(str(entry))
        hosts.add(parts.netloc.lower() if parts.netloc else str(entry).lower())
    return hosts


def _assert_host_allowed(url: str, hosts: set[str], *, kind: str) -> None:
    """校验 URL 的 host 在白名单内（每次跳转逐次校验）。"""
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.username is not None:
        raise UpstreamError(f"{kind}请求必须使用无内嵌凭证的 HTTPS 地址")
    netloc = parsed.netloc.lower()
    if netloc not in hosts:
        raise UpstreamError(f"{kind}请求跳转到未授权 host")


def _safe_file_entries(page: ParsedProjectPage, mirror_origin: tuple[str, str, int]) -> ParsedProjectPage:
    """只保留实际索引返回的安全 HTTPS 条目（逐 origin 去重校验）。"""
    checked = {}
    safe = []
    for entry in page.files:
        try:
            candidate = outbound.origin(entry.url)
            if candidate not in checked:
                if len(checked) >= MAX_FILE_ORIGINS:
                    raise UpstreamError("索引返回的下载地址过多")
                try:
                    outbound.resolve_target(entry.url, private_origins=(mirror_origin,))
                except SSRFBlockedError:
                    checked[candidate] = False
                else:
                    checked[candidate] = True
            if checked[candidate]:
                safe.append(entry)
        except SSRFBlockedError:
            continue
    if page.files and not safe:
        raise UpstreamError("索引没有安全的包下载地址")
    return dataclasses.replace(page, files=tuple(safe))


def _retry_after_seconds(value: str | None) -> float | None:
    """解析 Retry-After（只接受秒数形态，HTTP 日期形态不支持）。"""
    if value is None:
        return None
    try:
        seconds = value.strip()
        return float(seconds) if seconds.isascii() and seconds.isdigit() and len(seconds) <= 10 else None
    except ValueError:
        return None
