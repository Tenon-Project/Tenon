"""独立 Git Smart HTTP 数据面的无状态 ASGI 应用。

只依赖 ``receive``/``send`` 原始流、Redis Grant 与对象存储；不经过 Django
中间件，不读取 Django 请求体对象，不写本地临时文件。
"""
from __future__ import annotations

import asyncio
import base64
import binascii
import time
import zlib
from typing import Any, Callable
from urllib.parse import parse_qs

from asgiref.sync import sync_to_async

from src.apps.core.asgi_host import host_allowed, request_host
from src.apps.plugin.core.git_push_gateway import grants
from src.apps.plugin.core.git_push_gateway.bundle import bundle_header
from src.apps.plugin.core.git_push_gateway.config import (
    BASIC_REALM,
    GIT_PATH_RE,
    MAX_COMMANDS,
    MAX_HEADER_BYTES,
    GatewaySettings,
    gateway_settings,
)
from src.apps.plugin.core.git_push_gateway.pack import PackError, PackVerifier
from src.apps.plugin.core.git_push_gateway.pktline import (
    PktLineError,
    advertisement_body,
    error_report,
    parse_receive_commands,
    read_pkt_line,
    success_report,
)
from src.apps.plugin.core.git_push_gateway.s3_multipart import S3MultipartBundleSink
from src.util.logger import Log


class GitPushProtocolError(Exception):
    """请求不满足 Git Smart HTTP 协议，可回 report-status。"""


class ClientDisconnected(Exception):
    """客户端在请求体完成前断开。"""


class PayloadTooLarge(Exception):
    """请求体超过 Grant 允许的 bundle 上限。"""


class GatewayUnavailable(Exception):
    """Redis/Grant 查询不可用。"""


class _BodyStream:
    """把 ASGI ``receive`` 收敛成可读取的字节流，并做 gzip/上限处理。"""

    def __init__(
        self,
        receive: Callable[[], Any],
        *,
        gzip_encoded: bool,
        max_total_bytes: int,
    ) -> None:
        """绑定 receive 回调并初始化解压与限额状态。

        Args:
            receive: ASGI receive 回调。
            gzip_encoded: 请求体是否为 gzip 编码。
            max_total_bytes: 允许累积的最大字节数。
        """
        self._receive = receive
        self._gzip = gzip_encoded
        self._max_total = int(max_total_bytes)
        self._buffer = bytearray()
        self._raw_done = False
        self._gzip_pending = b""
        self._gzip_flushed = False
        self._decompressor = (
            zlib.decompressobj(16 + zlib.MAX_WBITS) if gzip_encoded else None
        )
        self._total = 0

    async def _receive_raw(self) -> bytes:
        """等待下一条 ASGI 请求消息并返回原始 body。

        Returns:
            消息中的 body 字节串。

        Raises:
            ClientDisconnected: 收到断开或非请求类型消息。
        """
        message = await self._receive()
        if message.get("type") == "http.disconnect":
            raise ClientDisconnected()
        if message.get("type") != "http.request":
            raise ClientDisconnected()
        if not message.get("more_body", False):
            self._raw_done = True
        body = message.get("body") or b""
        return bytes(body)

    def _append(self, data: bytes) -> None:
        """累积解码后的字节并强制总量上限。

        Args:
            data: 待追加的字节串。

        Raises:
            PayloadTooLarge: 累计字节超过上限。
        """
        if not data:
            return
        self._total += len(data)
        if self._total > self._max_total:
            raise PayloadTooLarge()
        self._buffer.extend(data)

    async def _pull(self) -> bool:
        """读取并解码下一段数据；返回 False 表示 EOF。"""
        while True:
            if self._gzip:
                if self._gzip_pending:
                    output = self._decompressor.decompress(self._gzip_pending, 16 * 1024 * 1024)
                    self._gzip_pending = self._decompressor.unconsumed_tail
                    if output:
                        self._append(output)
                        return True
                    if self._gzip_pending:
                        continue
                if self._raw_done:
                    if not self._gzip_flushed:
                        self._gzip_flushed = True
                        output = self._decompressor.flush()
                        if not self._decompressor.eof:
                            raise GitPushProtocolError("gzip 数据不完整")
                        if output:
                            self._append(output)
                            return True
                    return False
                body = await self._receive_raw()
                if body:
                    self._gzip_pending = body
                continue
            if self._raw_done:
                return False
            body = await self._receive_raw()
            if body:
                self._append(body)
                return True

    async def read_exactly(self, length: int) -> bytes:
        """读取恰好 length 字节；不足则协议错误。"""
        while len(self._buffer) < length:
            if not await self._pull():
                raise GitPushProtocolError("请求体截断")
        data = bytes(self._buffer[:length])
        del self._buffer[:length]
        return data

    async def read_pkt_line(self) -> bytes | None:
        """读取一条 pkt-line。"""
        return await read_pkt_line(self.read_exactly)

    async def iter_chunks(self):
        """迭代 flush-pkt 之后的剩余字节。"""
        while True:
            if self._buffer:
                data = bytes(self._buffer)
                self._buffer.clear()
                yield data
                continue
            if not await self._pull():
                return


class GitPushApplication:
    """Git Smart HTTP ASGI 入口，可注入 grant 解析器与写入器便于测试。"""

    def __init__(
        self,
        *,
        settings_obj: GatewaySettings | None = None,
        grant_resolver: Callable[[str], grants.GitPushGrant | None] | None = None,
        writer_factory: Callable[..., Any] | None = None,
        clock: Callable[[], float] = time.time,
    ) -> None:
        """组装网关设置、Grant 解析器、写入器工厂与时钟依赖。

        Args:
            settings_obj: 网关配置对象，缺省读全局配置。
            grant_resolver: 按 token 解析推送 Grant 的回调。
            writer_factory: bundle 写入器工厂，缺省用 S3 multipart。
            clock: 返回当前时间的时钟。
        """
        self._settings = settings_obj or gateway_settings()
        self._grant_resolver = grant_resolver or grants.resolve_token
        self._writer_factory = writer_factory or self._default_writer
        self._clock = clock
        self._active_pushes = 0

    @staticmethod
    def _default_writer(**kwargs) -> S3MultipartBundleSink:
        """默认 S3 multipart 写入器。"""
        return S3MultipartBundleSink(**kwargs)

    async def __call__(self, scope: dict, receive, send) -> None:
        """ASGI 入口；所有异常收敛为可诊断的 HTTP 响应。"""
        if scope.get("type") != "http":
            return
        try:
            await self._handle(scope, receive, send)
        except (ClientDisconnected, asyncio.CancelledError):
            return
        except Exception as exc:  # noqa: BLE001 - 数据面不得把异常泄漏成断连
            Log.error(
                f"[git-gateway] 未处理异常 path={scope.get('path')}: "
                f"{type(exc).__name__}: {exc}"
            )
            await self._safe_send(send, 500, b"internal error\n", "text/plain; charset=utf-8")

    async def _handle(self, scope: dict, receive, send) -> None:
        """路由请求：健康检查、路径匹配、Host 校验、Grant 解析与分发。

        Args:
            scope: ASGI HTTP scope。
            receive: ASGI receive 回调。
            send: ASGI send 回调。
        """
        path = str(scope.get("path") or "")
        method = str(scope.get("method") or "GET").upper()
        if path == "/healthz" and method == "GET":
            await self._send(send, 200, b"ok\n", "text/plain; charset=utf-8")
            return
        match = GIT_PATH_RE.match(path)
        if match is None:
            await self._send(send, 404, b"not found\n", "text/plain; charset=utf-8")
            return
        if not host_allowed(request_host(scope)):
            await self._send(send, 403, b"host not allowed\n", "text/plain; charset=utf-8")
            return
        token = _basic_token(scope)
        if not token:
            await self._unauthorized(send)
            return
        try:
            grant = await sync_to_async(self._grant_resolver, thread_sensitive=False)(token)
        except Exception as exc:  # noqa: BLE001
            Log.error(f"[git-gateway] Grant 查询失败: {type(exc).__name__}: {exc}")
            await self._send(send, 503, b"git gateway unavailable\n", "text/plain; charset=utf-8")
            return
        if grant is None:
            await self._unauthorized(send)
            return
        if (
            grant.namespace != match.group("namespace")
            or grant.resource_id != match.group("resource_id")
            or grant.repo != match.group("repo")
        ):
            await self._send(send, 403, b"token scope mismatch\n", "text/plain; charset=utf-8")
            return
        action = match.group("action")
        if action == "info/refs":
            await self._handle_info_refs(scope, send, method)
            return
        await self._handle_receive_pack(scope, receive, send, grant, method)

    async def _handle_info_refs(self, scope: dict, send, method: str) -> None:
        """处理 info/refs 请求：仅允许 GET 且服务为 git-receive-pack。

        Args:
            scope: ASGI HTTP scope。
            send: ASGI send 回调。
            method: 请求方法。
        """
        if method != "GET":
            await self._send(
                send, 405, b"method not allowed\n", "text/plain; charset=utf-8",
                extra_headers=[(b"allow", b"GET")],
            )
            return
        raw_query = scope.get("query_string") or b""
        query_text = raw_query.decode("latin-1") if isinstance(raw_query, bytes) else str(raw_query)
        query = parse_qs(query_text)
        services = query.get("service") or []
        if services != ["git-receive-pack"]:
            await self._send(
                send, 403, b"smart HTTP receive-pack required\n", "text/plain; charset=utf-8",
            )
            return
        await self._send(
            send,
            200,
            advertisement_body(),
            "application/x-git-receive-pack-advertisement",
        )

    async def _handle_receive_pack(self, scope: dict, receive, send, grant, method: str) -> None:
        """处理 receive-pack 推送：校验头与限额、取锁、流式写 bundle 并落回执。

        Args:
            scope: ASGI HTTP scope。
            receive: ASGI receive 回调。
            send: ASGI send 回调。
            grant: 已解析的推送 Grant。
            method: 请求方法。
        """
        if method != "POST":
            await self._send(
                send, 405, b"method not allowed\n", "text/plain; charset=utf-8",
                extra_headers=[(b"allow", b"POST")],
            )
            return
        content_type = _header(scope, "content-type").split(";", 1)[0].strip().lower()
        if content_type != "application/x-git-receive-pack-request":
            await self._send(send, 415, b"invalid content type\n", "text/plain; charset=utf-8")
            return
        encoding = _header(scope, "content-encoding").strip().lower()
        if encoding and encoding not in {"identity", "gzip"}:
            await self._send(send, 415, b"unsupported content encoding\n", "text/plain; charset=utf-8")
            return
        if _header(scope, "transfer-encoding") and _header(scope, "content-length"):
            await self._send(send, 400, b"conflicting length headers\n", "text/plain; charset=utf-8")
            return
        limit = min(grant.max_bytes, self._settings.max_bundle_bytes)
        content_length = _content_length(scope)
        if content_length is not None and content_length < 0:
            await self._send(send, 400, b"invalid content length\n", "text/plain; charset=utf-8")
            return
        if content_length is not None and content_length > limit + MAX_HEADER_BYTES + 1024 * 1024:
            await self._send(send, 413, b"payload too large\n", "text/plain; charset=utf-8")
            return
        if self._active_pushes >= self._settings.max_concurrent_pushes:
            await self._send(send, 503, b"too many concurrent pushes\n", "text/plain; charset=utf-8")
            return

        self._active_pushes += 1
        lock_value: str | None = None
        sink = None
        ref = ""
        try:
            lock_value = await sync_to_async(grants.acquire_lock, thread_sensitive=False)(grant)
            if lock_value is None:
                await self._send(send, 409, b"another push is in progress\n", "text/plain; charset=utf-8")
                return
            body = _BodyStream(
                receive,
                gzip_encoded=encoding == "gzip",
                max_total_bytes=limit + MAX_HEADER_BYTES,
            )
            payloads: list[bytes] = []
            header_bytes = 0
            while True:
                payload = await body.read_pkt_line()
                if payload is None:
                    break
                header_bytes += len(payload) + 4
                if header_bytes > MAX_HEADER_BYTES:
                    raise GitPushProtocolError("pkt-line 头部过长")
                payloads.append(payload)
                if len(payloads) > MAX_COMMANDS:
                    raise GitPushProtocolError("pkt-line 命令过多")
            command = parse_receive_commands(payloads)[0]
            ref = command.ref
            sink = self._writer_factory(
                storage_key=grant.storage_object_key,
                part_size_bytes=self._settings.part_size_bytes,
                metadata={
                    "plugin-id": grant.plugin_id,
                    "resource-id": grant.resource_id,
                    "repo": grant.repo,
                },
            )
            await sink.start(ref=command.ref, commit=command.new_sha)
            await sync_to_async(grants.clear_receipt, thread_sensitive=False)(
                grant.plugin_id, grant.namespace, grant.resource_id, grant.repo,
            )
            await sink.write(bundle_header(command.ref, command.new_sha))
            verifier = PackVerifier()
            last_progress = 0
            last_session = 0
            progress_step = min(self._settings.part_size_bytes, 4 * 1024 * 1024)
            async for chunk in body.iter_chunks():
                verifier.feed(chunk)
                await sink.write(chunk)
                if sink.bytes_written > limit:
                    raise PayloadTooLarge()
                if sink.bytes_written - last_session >= 1024 * 1024:
                    last_session = sink.bytes_written
                    await sync_to_async(grants.touch_session, thread_sensitive=False)(grant)
                if last_progress == 0 or sink.bytes_written - last_progress >= progress_step:
                    last_progress = sink.bytes_written
                    await sync_to_async(grants.record_progress, thread_sensitive=False)(
                        grant, sink.bytes_written,
                    )
            verifier.finish()
            result = await sink.finish()
            await sync_to_async(grants.record_receipt, thread_sensitive=False)(
                grant,
                ref=command.ref,
                commit=command.new_sha,
                size_bytes=result.size_bytes,
                bundle_sha256=result.sha256,
            )
            await self._send(
                send,
                200,
                success_report(command.ref),
                "application/x-git-receive-pack-result",
            )
            Log.info(
                f"[git-gateway] push ok grant={grant.grant_id} plugin={grant.plugin_id} "
                f"repo={grant.namespace}/{grant.resource_id}/{grant.repo} "
                f"ref={command.ref} commit={command.new_sha} bytes={result.size_bytes}"
            )
        except ClientDisconnected:
            if sink is not None:
                await sink.abort()
            return
        except PayloadTooLarge:
            if sink is not None:
                await sink.abort()
            await sync_to_async(grants.clear_progress, thread_sensitive=False)(grant)
            await self._safe_send(send, 413, b"payload too large\n", "text/plain; charset=utf-8")
            return
        except (PktLineError, PackError, GitPushProtocolError, ValueError) as exc:
            if sink is not None:
                await sink.abort()
            await sync_to_async(grants.clear_progress, thread_sensitive=False)(grant)
            await self._safe_send(
                send,
                200,
                error_report(ref, str(exc)),
                "application/x-git-receive-pack-result",
            )
            return
        except Exception as exc:  # noqa: BLE001
            if sink is not None:
                await sink.abort()
            await sync_to_async(grants.clear_progress, thread_sensitive=False)(grant)
            Log.error(
                f"[git-gateway] push failed grant={grant.grant_id} repo="
                f"{grant.namespace}/{grant.resource_id}/{grant.repo}: "
                f"{type(exc).__name__}: {exc}"
            )
            await self._safe_send(send, 500, b"storage or gateway failure\n", "text/plain; charset=utf-8")
            return
        finally:
            if lock_value is not None:
                try:
                    await sync_to_async(grants.release_lock, thread_sensitive=False)(grant, lock_value)
                except Exception as exc:  # noqa: BLE001
                    Log.warning(f"[git-gateway] 释放锁失败 grant={grant.grant_id}: {exc}")
            self._active_pushes = max(0, self._active_pushes - 1)

    @staticmethod
    async def _unauthorized(send) -> None:
        """返回 Basic 401，触发 git 客户端携带 URL userinfo。"""
        await GitPushApplication._send(
            send,
            401,
            b"authentication required\n",
            "text/plain; charset=utf-8",
            extra_headers=[(b"www-authenticate", f'Basic realm="{BASIC_REALM}"'.encode("ascii"))],
        )

    @staticmethod
    async def _send(
        send,
        status: int,
        body: bytes,
        content_type: str,
        *,
        extra_headers: list[tuple[bytes, bytes]] | None = None,
    ) -> None:
        """发送完整的 HTTP 响应（含固定安全头与附加头）。

        Args:
            send: ASGI send 回调。
            status: HTTP 状态码。
            body: 响应体字节串。
            content_type: 响应 Content-Type。
            extra_headers: 追加的 (名称, 值) 头列表。
        """
        headers = [
            (b"content-type", content_type.encode("ascii")),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"cache-control", b"no-cache"),
            (b"x-content-type-options", b"nosniff"),
        ]
        headers.extend(extra_headers or [])
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})

    @staticmethod
    async def _safe_send(send, status: int, body: bytes, content_type: str) -> None:
        """客户端可能已断开；发送失败只忽略，不覆盖原始结果。"""
        try:
            await GitPushApplication._send(send, status, body, content_type)
        except Exception:  # noqa: BLE001
            return


def _header(scope: dict, name: str) -> str:
    """读取 ASGI scope 中首个同名请求头。"""
    target = name.lower().encode("latin-1")
    for key, value in scope.get("headers") or ():
        if key.lower() == target:
            return value.decode("latin-1", errors="ignore").strip()
    return ""


def _basic_token(scope: dict) -> str:
    """从 ``Authorization: Basic`` 解析 ``oauth2:<token>`` 的 token 部分。"""
    value = _header(scope, "authorization")
    if not value.lower().startswith("basic "):
        return ""
    encoded = value[6:].strip()
    try:
        raw = base64.b64decode(encoded, validate=True).decode("utf-8")
    except (binascii.Error, UnicodeDecodeError, ValueError):
        return ""
    username, separator, token = raw.partition(":")
    if not separator or username.lower() != "oauth2":
        return ""
    return token.strip()


def _content_length(scope: dict) -> int | None:
    """解析 Content-Length；缺失返回 None，非法返回 -1（调用方按 400）。"""
    raw = _header(scope, "content-length")
    if not raw:
        return None
    try:
        value = int(raw)
    except ValueError:
        return -1
    return value if value >= 0 else -1


__all__ = ["GitPushApplication"]
