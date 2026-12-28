"""中性的有界插件下载响应；不暴露文件系统路径或宿主内部模块。"""
from __future__ import annotations


def stream_response(chunks, *, filename:str, size:int, byte_range:tuple[int,int,int]|None=None):
    """构造有界流式下载响应，支持整对象与字节区间两种形态。

    Args:
        chunks: 产出字节块的迭代器。
        filename: 下载文件名（不含控制字符，长度不超过 200）。
        size: 响应体总字节数，必须在 0 到 1 GiB 之间。
        byte_range: 可选的 ``(start, end, total)`` 字节区间，提供时返回 206。

    Returns:
        带 Content-Length / Content-Disposition（及区间时的 Content-Range）
        的 ``StreamingHttpResponse``。

    Raises:
        ValueError: 长度、文件名或字节区间不合法时抛出。
    """
    if type(size) is not int or not 0<=size<=1024**3:
        raise ValueError('invalid download length')
    if not isinstance(filename,str) or not filename or len(filename)>200 or any(ord(c)<32 or ord(c)==127 for c in filename):
        raise ValueError('invalid download name')
    # 仅在受信任作用域内导入：构造会触发迭代器协议，必须在该作用域关闭后、
    # 调用方插件沙箱之下进行。
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from django.http import StreamingHttpResponse
        from django.utils.http import content_disposition_header
    status=206 if byte_range is not None else 200
    if byte_range is not None:
        if type(byte_range) is not tuple or len(byte_range)!=3 or any(type(v) is not int for v in byte_range):
            raise ValueError('invalid download byte range')
        start,end,total=byte_range
        if not 0<=start<=end<total<=1024**3 or end-start+1!=size:
            raise ValueError('invalid download byte range')
    response=StreamingHttpResponse(chunks,status=status,content_type='application/octet-stream')
    response['Content-Length']=str(size)
    response['Content-Disposition']=content_disposition_header(True,filename)
    if byte_range is not None:response['Content-Range']=f'bytes {start}-{end}/{total}'
    return response


def issue_stream_download_ticket(request, path:str):
    """为本插件已批准的 GET 流式路由签发一次性用户下载票据。

    Args:
        request: 当前宿主请求对象。
        path: 已批准流式路由的路径（不超过 512 字符）。

    Returns:
        宿主签发的一次性下载票据对象。

    Raises:
        ValueError: 路由路径不是字符串或超长时抛出。
    """
    if not isinstance(path,str) or len(path)>512:
        raise ValueError('invalid download route path')
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from src.apps.plugin.core.declared_download_stream import issue_bound_download_ticket
    return issue_bound_download_ticket(request,path)
