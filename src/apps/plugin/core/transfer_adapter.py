"""宿主侧并行传输 Port 的默认实现。

插件沙箱禁止 ``threading`` / ``subprocess`` / ``socket``，因此并行下载必须在
宿主进程内完成。本模块把分块并行、断点跳过、指数退避重试与完整性校验收敛
到一处，插件只提交来源清单。

实现沿用仓库既有分块上传的范式：每个分块写独立对象，全部就绪后用服务端
``compose_object`` 合成目标对象，最后按需核对 SHA-256。分块对象存在即跳过，
因此重启后再次提交同一请求即为断点续传。
"""

from __future__ import annotations

import hashlib
import random
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from urllib.parse import urljoin, urlparse, urlsplit

from src.apps.plugin.core.network_policy import (
    MAX_REDIRECTS,
    policy_from_egress,
    validate_url,
)
from src.plugin_sdk.transfer import (
    TransferOutcome,
    TransferRequest,
    TransferResult,
    TransferSource,
)


_SEGMENT_SUFFIX = ".segment"
_CHUNK_BYTES = 1024 * 1024
_MAX_TRANSFER_WORKERS = 16


class TransferError(RuntimeError):
    """并行传输失败。

    Attributes:
        reason: 稳定的错误代号，供插件按类型分支处理。
    """

    def __init__(self, reason: str) -> None:
        """初始化传输错误并记录稳定错误代号。"""
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class _Fetched:
    """单个分块或整文件的下载结果。

    Attributes:
        data: 分块字节内容。
        attempts: 实际尝试次数。
    """

    data: bytes
    attempts: int


class ParallelTransferAdapter:
    """基于命名出口的并行下载适配器。

    Attributes:
        _egress_resolver: 解析插件命名出口定义的函数。
        _storage: 存储端口，用于读写与合成对象。
        _secret_resolver: 解析 ``plugin-secret://`` 引用的函数。
        _session_factory: HTTP 会话工厂，便于测试替换。
    """

    def __init__(
        self,
        *,
        egress_resolver,
        storage,
        secret_resolver=None,
        session_factory=None,
    ) -> None:
        """初始化适配器。

        Args:
            egress_resolver: 按出口名返回出口定义的函数。
            storage: 提供 head_object / write_object / compose_object 的存储端口。
            secret_resolver: 可选，按 secret_ref 返回明文的函数。
            session_factory: 可选，返回 ``requests.Session`` 的工厂。
        """
        self._egress_resolver = egress_resolver
        self._storage = storage
        self._secret_resolver = secret_resolver
        self._session_factory = session_factory

    def download(self, request: TransferRequest) -> TransferResult:
        """执行批量并行下载。

        Args:
            request: 已通过校验的传输请求。

        Returns:
            每个来源的结果与汇总统计。
        """
        if not isinstance(request, TransferRequest):
            request = TransferRequest.parse(dict(request or {}), plugin_id=str(
                (request or {}).get("plugin_id") or ""
            ))
        definition = self._egress_resolver(request.egress)
        if definition is None:
            raise PermissionError("transfer_egress_not_declared")
        policy = policy_from_egress(definition)
        authorization = self._authorization_header(request)
        deadline = time.monotonic() + request.deadline_seconds
        workers = min(request.concurrency, _MAX_TRANSFER_WORKERS)
        outcomes: list[TransferOutcome | None] = [None] * len(request.sources)
        with ThreadPoolExecutor(
            max_workers=max(1, workers),
            thread_name_prefix="plugin-transfer",
        ) as pool:
            futures = {
                pool.submit(
                    self._transfer_one,
                    request,
                    source,
                    policy,
                    authorization,
                    deadline,
                ): index
                for index, source in enumerate(request.sources)
            }
            for future, index in futures.items():
                try:
                    outcomes[index] = future.result()
                except TransferError as exc:
                    outcomes[index] = TransferOutcome(
                        destination_key=request.sources[index].destination_key,
                        state="failed",
                        error=exc.reason,
                    )
                except Exception as exc:  # noqa: BLE001 - 逐来源隔离，避免整批中断
                    outcomes[index] = TransferOutcome(
                        destination_key=request.sources[index].destination_key,
                        state="failed",
                        error=type(exc).__name__,
                    )
        resolved = tuple(item for item in outcomes if item is not None)
        return TransferResult(
            outcomes=resolved,
            bytes_written=sum(item.size_bytes for item in resolved if item.state == "completed"),
            failed_count=sum(1 for item in resolved if item.state == "failed"),
        )

    def _authorization_header(self, request: TransferRequest) -> str:
        """构造注入到请求头的认证值。

        Args:
            request: 传输请求。

        Returns:
            ``<scheme> <secret>`` 或空串。
        """
        if not request.secret_ref:
            return ""
        if self._secret_resolver is None:
            raise TransferError("transfer_secret_resolver_unavailable")
        plaintext = self._secret_resolver(request.secret_ref)
        if not plaintext:
            raise TransferError("transfer_secret_unresolved")
        return f"{request.authorization_scheme} {plaintext}"

    def _transfer_one(
        self,
        request: TransferRequest,
        source: TransferSource,
        policy,
        authorization: str,
        deadline: float,
    ) -> TransferOutcome:
        """下载单个来源到目标对象。

        Args:
            request: 传输请求。
            source: 单个来源。
            policy: 网络策略。
            authorization: 认证头取值。
            deadline: 单调时钟截止点。

        Returns:
            该来源的结果。
        """
        plugin_id = request.plugin_id
        existing = self._storage.head_object(plugin_id, source.destination_key)
        if existing is not None and request.resume and source.size_bytes > 0:
            if existing.size_bytes == source.size_bytes:
                digest = self._storage.sha256_object(plugin_id, source.destination_key)
                if not source.sha256 or digest == source.sha256:
                    return TransferOutcome(
                        destination_key=source.destination_key,
                        state="skipped",
                        size_bytes=existing.size_bytes,
                        sha256=digest,
                    )
        total_size = source.size_bytes
        if total_size <= 0:
            total_size = self._remote_size(source.url, policy, authorization)
            if total_size <= 0:
                raise TransferError("transfer_size_unknown")
        segments = self._segment_ranges(total_size, request.segment_bytes)
        single_segment = len(segments) == 1
        segment_keys: list[str] = []
        attempts = 0
        for index, (offset, length) in enumerate(segments):
            segment_key = (
                source.destination_key
                if single_segment
                else f"{source.destination_key}{_SEGMENT_SUFFIX}.{index:05d}"
            )
            segment_keys.append(segment_key)
            if request.resume and self._has_object(plugin_id, segment_key):
                continue
            self._ensure_deadline(deadline)
            fetched = self._fetch_range(
                source.url,
                policy,
                authorization,
                offset,
                length,
                request.max_retries,
                deadline,
            )
            attempts = max(attempts, fetched.attempts)
            self._storage.write_object(
                plugin_id, segment_key, fetched.data,
                content_type="application/octet-stream",
            )
        if single_segment and segment_keys[0] == source.destination_key:
            digest = self._storage.sha256_object(plugin_id, source.destination_key)
            self._assert_digest(source, digest)
            return TransferOutcome(
                destination_key=source.destination_key,
                state="completed",
                size_bytes=total_size,
                sha256=digest,
                attempts=attempts,
            )
        self._compose(plugin_id, source.destination_key, segment_keys)
        digest = self._storage.sha256_object(plugin_id, source.destination_key)
        self._assert_digest(source, digest)
        self._cleanup_segments(plugin_id, segment_keys)
        return TransferOutcome(
            destination_key=source.destination_key,
            state="completed",
            size_bytes=total_size,
            sha256=digest,
            attempts=attempts,
        )

    @staticmethod
    def _assert_digest(source: TransferSource, digest: str) -> None:
        """核对内容摘要。

        Args:
            source: 来源声明。
            digest: 实际摘要。

        Raises:
            TransferError: 摘要与声明不符。
        """
        if source.sha256 and digest != source.sha256:
            raise TransferError("transfer_digest_mismatch")

    def _has_object(self, plugin_id: str, key: str) -> bool:
        """判断对象是否已存在。

        Args:
            plugin_id: 插件归属。
            key: 对象键。

        Returns:
            存在时为真。
        """
        return self._storage.head_object(plugin_id, key) is not None

    def _cleanup_segments(self, plugin_id: str, segment_keys: list[str]) -> None:
        """删除已合成的分块对象。

        Args:
            plugin_id: 插件归属。
            segment_keys: 分块对象键列表。
        """
        for key in segment_keys:
            try:
                self._storage.delete_object(plugin_id, key)
            except Exception:
                # 分块清理失败不影响已完成的目标对象；残留分块在下次同键
                # 传输时会被 resume 命中，不会污染其它来源。
                continue

    def _compose(self, plugin_id: str, target_key: str, segment_keys: list[str]) -> None:
        """把分块对象合成为目标对象。

        Args:
            plugin_id: 插件归属。
            target_key: 目标对象键。
            segment_keys: 有序分块键。

        Raises:
            TransferError: 合成为空或失败。
        """
        from src.apps.plugin.ports.storage import ComposeSourceSpec

        specs = []
        for key in segment_keys:
            meta = self._storage.head_object(plugin_id, key)
            if meta is None:
                raise TransferError("transfer_segment_missing")
            specs.append(ComposeSourceSpec(key=key, size_bytes=meta.size_bytes))
        if not specs:
            raise TransferError("transfer_segments_empty")
        self._storage.compose_object(
            plugin_id,
            target_key,
            tuple(specs),
            content_type="application/octet-stream",
        )

    @staticmethod
    def _segment_ranges(total_size: int, segment_bytes: int) -> list[tuple[int, int]]:
        """按分块大小切分字节区间。

        Args:
            total_size: 文件总字节数。
            segment_bytes: 单块字节数。

        Returns:
            ``(offset, length)`` 区间列表。
        """
        if total_size <= 0:
            return []
        ranges: list[tuple[int, int]] = []
        offset = 0
        while offset < total_size:
            length = min(segment_bytes, total_size - offset)
            ranges.append((offset, length))
            offset += length
        return ranges

    @staticmethod
    def _ensure_deadline(deadline: float) -> None:
        """在截止点之后拒绝继续传输。

        Args:
            deadline: 单调时钟截止点。

        Raises:
            TransferError: 已超期。
        """
        if time.monotonic() >= deadline:
            raise TransferError("transfer_deadline_exceeded")

    def _session(self):
        """返回 HTTP 会话。

        Returns:
            ``requests.Session`` 实例。
        """
        if self._session_factory is not None:
            return self._session_factory()
        import requests

        return requests.Session()

    def _remote_size(self, url: str, policy, authorization: str) -> int:
        """通过 HEAD 获取远端大小。

        Args:
            url: 下载地址。
            policy: 网络策略。
            authorization: 认证头取值。

        Returns:
            远端声明的字节数；未知时为 0。
        """
        headers = {"Authorization": authorization} if authorization else {}
        session = self._session()
        try:
            validate_url("GET", url, policy)
            response = session.request(
                "GET", url, headers=headers, stream=True,
                timeout=policy.timeout_seconds, allow_redirects=False,
            )
            try:
                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")
                    if not location:
                        raise TransferError("transfer_redirect_invalid")
                    return self._remote_size(urljoin(url, location), policy, authorization)
                value = response.headers.get("Content-Length")
                return int(value) if value and value.isdigit() else 0
            finally:
                response.close()
        finally:
            session.close()

    def _fetch_range(
        self,
        url: str,
        policy,
        authorization: str,
        offset: int,
        length: int,
        max_retries: int,
        deadline: float,
    ) -> _Fetched:
        """下载指定字节区间，失败按指数退避重试。

        Args:
            url: 下载地址。
            policy: 网络策略。
            authorization: 认证头取值。
            offset: 起始字节。
            length: 字节数。
            max_retries: 最大重试次数。
            deadline: 单调时钟截止点。

        Returns:
            区间内容与尝试次数。

        Raises:
            TransferError: 重试耗尽或遇到不可重试错误。
        """
        attempt = 0
        last_reason = "transfer_download_failed"
        while attempt <= max_retries:
            attempt += 1
            self._ensure_deadline(deadline)
            try:
                return _Fetched(
                    data=self._fetch_once(url, policy, authorization, offset, length),
                    attempts=attempt,
                )
            except _RetryableTransferError as exc:
                last_reason = exc.reason
                if attempt > max_retries:
                    break
                self._sleep_backoff(attempt, deadline)
            except _FatalTransferError as exc:
                raise TransferError(exc.reason) from exc
        raise TransferError(last_reason)

    @staticmethod
    def _sleep_backoff(attempt: int, deadline: float) -> None:
        """在截止时间内指数退避并加入抖动。

        Args:
            attempt: 当前尝试序号。
            deadline: 单调时钟截止点。
        """
        delay = min(30.0, 0.5 * (2 ** (attempt - 1)))
        delay *= 0.5 + random.random() * 0.5
        remaining = max(0.0, deadline - time.monotonic())
        if remaining <= 0:
            return
        time.sleep(min(delay, remaining))

    def _fetch_once(
        self,
        url: str,
        policy,
        authorization: str,
        offset: int,
        length: int,
    ) -> bytes:
        """执行一次带 Range 的流式请求。

        Args:
            url: 下载地址。
            policy: 网络策略。
            authorization: 认证头取值。
            offset: 起始字节。
            length: 字节数。

        Returns:
            区间内容。

        Raises:
            _RetryableTransferError: 网络或 5xx 类可重试失败。
            _FatalTransferError: 4xx 或安全校验失败。
        """
        headers: dict[str, str] = {}
        initial_origin = _origin(url)
        current_url = url
        for _redirect_index in range(MAX_REDIRECTS + 1):
            try:
                validate_url("GET", current_url, policy)
            except Exception as exc:  # noqa: BLE001 - SSRF/白名单拒绝不可重试
                # 出口策略拒绝要给出可操作原因（未声明出口 / 协议端口不符 /
                # SSRF 判定），否则运维无从下手。但只有策略类异常（PermissionError
                # 家族）的消息是安全的；其它异常一律只透出类型，避免把上游配置
                # 里的凭据带进 API 响应。
                host = urlparse(current_url).hostname or current_url
                detail = str(exc) if isinstance(exc, PermissionError) else type(exc).__name__
                raise _FatalTransferError(
                    f"transfer_url_rejected: {host}: {detail}"
                ) from exc
            request_headers = dict(headers)
            if authorization and _origin(current_url) == initial_origin:
                request_headers["Authorization"] = authorization
            request_headers["Range"] = f"bytes={offset}-{offset + length - 1}"
            session = self._session()
            try:
                response = session.request(
                    "GET",
                    current_url,
                    headers=request_headers,
                    stream=True,
                    timeout=policy.timeout_seconds,
                    allow_redirects=False,
                )
            except Exception as exc:  # noqa: BLE001 - 连接类错误可重试
                session.close()
                raise _RetryableTransferError("transfer_connection_failed") from exc
            try:
                if response.is_redirect or response.is_permanent_redirect:
                    location = response.headers.get("Location")
                    if not location:
                        raise _FatalTransferError("transfer_redirect_invalid")
                    current_url = urljoin(current_url, location)
                    continue
                status = int(response.status_code or 0)
                if status in {408, 425, 429} or 500 <= status < 600:
                    raise _RetryableTransferError("transfer_http_retryable")
                if status < 200 or status >= 300:
                    raise _FatalTransferError("transfer_http_error")
                buffer = bytearray()
                for chunk in response.iter_content(chunk_size=_CHUNK_BYTES):
                    payload = bytes(chunk or b"")
                    if not payload:
                        continue
                    buffer.extend(payload)
                    if len(buffer) > length:
                        raise _FatalTransferError("transfer_size_exceeded")
                if len(buffer) != length:
                    raise _RetryableTransferError("transfer_truncated")
                return bytes(buffer)
            finally:
                response.close()
                session.close()
        raise _FatalTransferError("transfer_redirect_limit_exceeded")


class _RetryableTransferError(Exception):
    """可重试的传输失败。"""

    def __init__(self, reason: str) -> None:
        """初始化可重试传输错误。"""
        super().__init__(reason)
        self.reason = reason


class _FatalTransferError(Exception):
    """不可重试的传输失败。"""

    def __init__(self, reason: str) -> None:
        """初始化不可重试传输错误。"""
        super().__init__(reason)
        self.reason = reason


def _origin(url: str) -> tuple[str, str, int]:
    """返回 URL 的 (scheme, host, port) 三元组。

    Args:
        url: 待解析地址。

    Returns:
        规范化后的三元组。
    """
    parsed = urlsplit(str(url or ""))
    default_port = 443 if parsed.scheme.lower() == "https" else 80
    try:
        port = parsed.port or default_port
    except ValueError:
        port = default_port
    return parsed.scheme.lower(), str(parsed.hostname or "").lower(), port


__all__ = ["ParallelTransferAdapter", "TransferError"]
