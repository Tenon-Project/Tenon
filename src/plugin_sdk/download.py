"""Neutral bounded plugin download response. No filesystem path or host imports exposed."""
from __future__ import annotations


def stream_response(chunks, *, filename:str, size:int, byte_range:tuple[int,int,int]|None=None):
    if type(size) is not int or not 0<=size<=1024**3:
        raise ValueError('invalid download length')
    if not isinstance(filename,str) or not filename or len(filename)>200 or any(ord(c)<32 or ord(c)==127 for c in filename):
        raise ValueError('invalid download name')
    # Only import in trusted scope. Construction calls iterator protocol and
    # must happen after that scope is closed, under the caller plugin sandbox.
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
    """Issue an existing one-time user ticket for this plugin's approved GET stream route."""
    if not isinstance(path,str) or len(path)>512:
        raise ValueError('invalid download route path')
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from src.apps.plugin.core.declared_download_stream import issue_bound_download_ticket
    return issue_bound_download_ticket(request,path)
