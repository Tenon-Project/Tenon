import os
import urllib
import mimetypes

import aiofiles
from django.http import StreamingHttpResponse


def _file_iterator(file_path, chunk_size=8192):
    with open(file_path, mode='rb') as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            yield chunk


async def _async_file_iterator(file_path, chunk_size=8192):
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
    """同步返回文件"""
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
    """异步返回文件"""
    response = StreamingHttpResponse(_async_file_iterator(file_path, chunk_size))
    response['Content-Type'] = content_type or (
        mimetypes.guess_type(file_path)[0] if not as_attachment else None
    ) or 'application/octet-stream'
    encoded_file_name = urllib.parse.quote(file_name if file_name is not None else os.path.basename(file_path))
    disposition = 'attachment' if as_attachment else 'inline'
    response['Content-Disposition'] = f'{disposition}; filename={encoded_file_name}'
    return response
