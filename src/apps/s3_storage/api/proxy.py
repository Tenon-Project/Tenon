"""S3 本地模式的票据代理端点（capability URL）。

本地文件系统无法生成预签名 URL，改由 Panel 签发 HMAC 票据代替：

- ``GET  /api/s3/storage/object/<ticket>``  重定向到 S3 或流式下发本地对象；
- ``PUT  /api/s3/storage/object/<ticket>``  按票据大小上限接收请求体并写入本地。

端点本身免登录头（与预签名 URL 语义一致：票据即凭证），因此票据绑定
bucket + key、使用短 TTL，并对 PUT 限制大小上限。
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator
from typing import BinaryIO

from asgiref.sync import sync_to_async
from django.core.handlers.asgi import ASGIRequest
from django.http import FileResponse, HttpRequest, HttpResponseRedirect, JsonResponse, StreamingHttpResponse
from django.views.decorators.http import require_http_methods

from src.apps.s3_storage import local_backend, tickets
from src.util import s3Utils
from src.util.logger import Log

_CHUNK_SIZE = 1024 * 1024


class _AsyncObjectStream:
    """以有界块异步输出对象数据，并在响应结束后释放句柄。"""

    def __init__(self, handle: BinaryIO | s3Utils._S3ResponseGuard) -> None:
        """初始化异步流包装器。

        Args:
            handle: 底层二进制文件句柄或 S3 响应守卫对象。
        """
        self.handle = handle

    async def __aiter__(self) -> AsyncIterator[bytes]:
        """在工作线程中分块读取底层句柄并异步产出字节流。

        Yields:
            bytes: 单次最多 ``_CHUNK_SIZE`` 字节的对象数据块。
        """
        read = sync_to_async(self.handle.read, thread_sensitive=False)
        while chunk := await read(_CHUNK_SIZE):
            yield chunk

    def close(self) -> None:
        """在 Django 响应生命周期结束时关闭底层句柄。"""
        self.handle.close()


@require_http_methods(["GET", "PUT"])
def object_proxy(request: HttpRequest, ticket: str) -> StreamingHttpResponse | HttpResponseRedirect | JsonResponse:
    """票据代理入口：按 HTTP 方法分派下载或上传。

    Args:
        request: 传入的 Django HTTP 请求（GET 或 PUT）。
        ticket: URL 路径中的 HMAC 能力票据。

    Returns:
        StreamingHttpResponse | HttpResponseRedirect | JsonResponse: 下载流、S3 重定向、上传结果 JSON 或错误响应。
    """
    try:
        parsed = tickets.verify_ticket(ticket)
    except (tickets.TicketError, ValueError):
        return JsonResponse({"code": "INVALID_TICKET", "message": "票据无效或已过期"}, status=403)
    if parsed.bucket != s3Utils.get_s3_bucket():
        return JsonResponse({"code": "INVALID_TICKET", "message": "票据存储桶无效"}, status=403)
    if request.method == "PUT":
        return _handle_upload(request, parsed)
    return _handle_download(parsed, asynchronous=isinstance(request, ASGIRequest))


def _handle_download(
    parsed: tickets.ObjectTicket, *, asynchronous: bool,
) -> StreamingHttpResponse | HttpResponseRedirect | JsonResponse:
    """流式下发对象，确保已回迁的对象仍可通过原票据下载。

    Args:
        parsed: 已校验的对象票据载荷。
        asynchronous: 是否处于 ASGI 模式并需要异步流式响应。

    Returns:
        StreamingHttpResponse | HttpResponseRedirect | JsonResponse: S3 预签名重定向、流式响应或错误 JSON。
    """
    if parsed.op != "get":
        return JsonResponse({"code": "TICKET_OP_MISMATCH", "message": "票据不允许下载"}, status=403)
    url = s3Utils.get_presigned_url(parsed.key, ticket_expires_at=parsed.exp)
    if url:
        response = HttpResponseRedirect(url)
        response['Cache-Control'] = 'private, no-store'
        return response
    try:
        handle = s3Utils.open_s3_read_stream(parsed.key)
    except FileNotFoundError:
        return JsonResponse({"code": "OBJECT_NOT_FOUND", "message": "对象不存在"}, status=404)
    except Exception as exc:
        Log.error(f"票据代理下载打开对象失败: {exc}")
        return JsonResponse({"code": "LOCAL_STORAGE_ERROR", "message": "本地存储读取失败"}, status=500)

    if asynchronous:
        response = StreamingHttpResponse(_AsyncObjectStream(handle), content_type='application/octet-stream')
    else:
        response = FileResponse(handle, content_type='application/octet-stream')
        response.block_size = _CHUNK_SIZE
    size = handle.content_length if isinstance(handle, s3Utils._S3ResponseGuard) else os.fstat(handle.fileno()).st_size
    if size is not None:
        response['Content-Length'] = str(size)
    # 票据 URL 直连模型：禁止缓存，避免票据过期后仍命中旧副本。
    response["Cache-Control"] = "private, no-store"
    return response


def _handle_upload(request: HttpRequest, parsed: tickets.ObjectTicket) -> JsonResponse:
    """按票据大小上限将上传体流式写入本地文件系统。

    不信任 ``CONTENT_LENGTH``，因为分块传输可能省略该请求头。

    Args:
        request: 传入的 Django PUT 请求。
        parsed: 已校验的对象票据载荷。

    Returns:
        JsonResponse: 包含对象 ``size`` 与 ``sha256`` 的响应，或错误 JSON。
    """
    if parsed.op != "put":
        return JsonResponse({"code": "TICKET_OP_MISMATCH", "message": "票据不允许上传"}, status=403)
    # 在流式写入时逐块强制大小上限：CONTENT_LENGTH 可能被 chunked 传输省略。
    try:
        info = s3Utils.store_local_object(parsed.key, lambda: local_backend.put_stream(
            parsed.bucket,
            parsed.key,
            iter(lambda: request.read(_CHUNK_SIZE), b''),
            max_size=parsed.max_size,
            # 保留客户端声明的 MIME 类型供后续回迁写回 S3 使用，避免 manifest 等对象被降级。
            content_type=(
                request.headers.get('Content-Type') or 'application/octet-stream'
            ),
        ))
    except local_backend.UploadLimitExceeded:
        return JsonResponse({"code": "OBJECT_TOO_LARGE", "message": "对象超过票据大小上限"}, status=413)
    except Exception as exc:
        Log.error(f"票据代理上传写入失败: {exc}")
        return JsonResponse({"code": "LOCAL_STORAGE_ERROR", "message": "本地存储写入失败"}, status=500)
    # 立即登记待回迁：避免等待 15 分钟一次的对账任务期间发生崩溃或换卷导致文件滞留本地。
    return JsonResponse({
        "code": 0,
        "data": {"size": info.size, "sha256": info.sha256},
    })
