import os
import urllib
import mimetypes

import aiofiles
from django.http import StreamingHttpResponse


def _file_iterator(file_path, chunk_size=8192):
    """按固定块大小同步流式读取文件内容。

    Args:
        file_path: 本地文件路径。
        chunk_size: 每次读取的字节数。

    Yields:
        读取到的二进制数据块。
    """
    with open(file_path, mode='rb') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            yield chunk


async def _async_file_iterator(file_path, chunk_size=8192):
    """按固定块大小异步流式读取文件内容。

    Args:
        file_path: 本地文件路径。
        chunk_size: 每次读取的字节数。

    Yields:
        读取到的二进制数据块。
    """
    async with aiofiles.open(file_path, mode='rb') as f:
        while True:
            chunk = await f.read(chunk_size)
            if not chunk:
                break
            yield chunk


def get_file_response(
        file_path: str,
        file_name: str = None,
        chunk_size: int = 8192,
        content_type: str = None,
        as_attachment: bool = True,
):
    """构造同步流式文件下载或内联展示响应。

    Args:
        file_path: 本地文件路径。
        file_name: 响应头中使用的下载文件名；缺省取文件基本名。
        chunk_size: 流式读取分块大小（字节）。
        content_type: 显式 MIME 类型；缺省按模式自动推断或回退二进制流。
        as_attachment: 为 True 时以附件下载返回，否则内联展示。

    Returns:
        Django ``StreamingHttpResponse`` 对象。
    """
    iterator = _file_iterator(file_path, chunk_size)
    response = StreamingHttpResponse(iterator)
    response['Content-Type'] = content_type or (
        mimetypes.guess_type(file_path)[0] if not as_attachment else None
    ) or 'application/octet-stream'
    encoded_file_name = urllib.parse.quote(file_name if file_name is not None else os.path.basename(file_path))
    disposition = 'attachment' if as_attachment else 'inline'
    response['Content-Disposition'] = f'{disposition}; filename={encoded_file_name}'
    return response

async def async_file_response(
        file_path: str,
        file_name: str = None,
        chunk_size: int = 8192,
        content_type: str = None,
        as_attachment: bool = True,
):
    """构造异步流式文件下载或内联展示响应。

    Args:
        file_path: 本地文件路径。
        file_name: 响应头中使用的下载文件名；缺省取文件基本名。
        chunk_size: 流式读取分块大小（字节）。
        content_type: 显式 MIME 类型；缺省按模式自动推断或回退二进制流。
        as_attachment: 为 True 时以附件下载返回，否则内联展示。

    Returns:
        Django ``StreamingHttpResponse`` 对象。
    """
    response = StreamingHttpResponse(_async_file_iterator(file_path, chunk_size))
    response['Content-Type'] = content_type or (
        mimetypes.guess_type(file_path)[0] if not as_attachment else None
    ) or 'application/octet-stream'
    encoded_file_name = urllib.parse.quote(file_name if file_name is not None else os.path.basename(file_path))
    disposition = 'attachment' if as_attachment else 'inline'
    response['Content-Disposition'] = f'{disposition}; filename={encoded_file_name}'
    return response
