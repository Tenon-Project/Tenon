"""S3 本地模式的票据代理端点（capability URL）。

本地文件系统无法生成预签名 URL，由 Panel 签发 HMAC 票据代替：

- ``GET  /api/s3/storage/object/<ticket>``  重定向到 S3 或流式下发本地对象；
- ``PUT  /api/s3/storage/object/<ticket>``  按票据大小上限收体落本地。

端点本身免登录头（与预签名 URL 语义一致：票据即凭证），因此票据绑定
bucket + key、短 TTL、PUT 带大小上限。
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
    """以有界块异步输出对象并在响应结束后释放句柄。"""

    def __init__(self, handle: BinaryIO | s3Utils._S3ResponseGuard) -> None:
        self.handle = handle

    async def __aiter__(self) -> AsyncIterator[bytes]:
        read = sync_to_async(self.handle.read, thread_sensitive=False)
        while chunk := await read(_CHUNK_SIZE):
            yield chunk

    def close(self) -> None:
        """由 Django 响应生命周期关闭句柄。"""
        self.handle.close()


@require_http_methods(["GET", "PUT"])
def object_proxy(request: HttpRequest, ticket: str) -> StreamingHttpResponse | HttpResponseRedirect | JsonResponse:
    """票据代理入口：按 HTTP 方法分派下载/上传。"""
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
    """流式下发对象，已回迁的对象仍可通过原票据下载。"""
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
    # 票据 URL 直连模型：禁缓存，避免票据过期后仍命中旧副本。
    response["Cache-Control"] = "private, no-store"
    return response


def _handle_upload(request: HttpRequest, parsed: tickets.ObjectTicket) -> JsonResponse:
    """按票据大小上限收体写入本地文件系统（流式，不信任 CONTENT_LENGTH）。"""
    if parsed.op != "put":
        return JsonResponse({"code": "TICKET_OP_MISMATCH", "message": "票据不允许上传"}, status=403)
    # 大小上限在流式写入时逐块强制：CONTENT_LENGTH 可被 chunked 传输省略，
    # 不能作为唯一依据。
    try:
        info = s3Utils.store_local_object(parsed.key, lambda: local_backend.put_stream(
            parsed.bucket,
            parsed.key,
            iter(lambda: request.read(_CHUNK_SIZE), b''),
            max_size=parsed.max_size,
            # 保留浏览器声明的 MIME：回迁写回 S3 时用它，避免 registry
            # manifest 等对象被降级成 application/octet-stream。
            content_type=(
                request.headers.get('Content-Type') or 'application/octet-stream'
            ),
        ))
    except local_backend.UploadLimitExceeded:
        return JsonResponse({"code": "OBJECT_TOO_LARGE", "message": "对象超过票据大小上限"}, status=413)
    except Exception as exc:
        Log.error(f"票据代理上传写入失败: {exc}")
        return JsonResponse({"code": "LOCAL_STORAGE_ERROR", "message": "本地存储写入失败"}, status=500)
    # 立即登记待回迁：不登记就只能等 15 分钟一次的 reconcile 补登，窗口内
    # 进程崩溃/换卷会让这个文件永远不被迁走（local 有、S3 无）。
    return JsonResponse({
        "code": 0,
        "data": {"size": info.size, "sha256": info.sha256},
    })
