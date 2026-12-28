"""统一 API 响应构造与文件流式下载响应封装。"""

from urllib.parse import quote

from django.http import StreamingHttpResponse

from src.util import file_util
from src.util.response_serializers import api_success, api_fail, api_error as _api_error_response, i18n_text


def success(data='', msg='success', http_code=200, **_kwargs):
    """构造成功响应。

    Args:
        data: 响应数据体。
        msg: 提示信息。
        http_code: 业务响应码。
        **_kwargs: 透传给统一响应结构的附加字段。

    Returns:
        统一格式的成功响应对象。
    """
    return api_success(data=data, message=msg, http_status=http_code, **_kwargs)


def error(msg='error', http_code=200, **_kwargs):
    """构造业务失败响应。

    Args:
        msg: 错误提示信息。
        http_code: 业务响应码。
        **_kwargs: 透传给统一响应结构的附加字段。

    Returns:
        统一格式的失败响应对象。
    """
    return api_fail(message=msg, http_status=http_code, **_kwargs)


def api_error(msg='error', http_code=403, **_kwargs):
    """构造接口层错误响应。

    Args:
        msg: 错误提示信息。
        http_code: 业务响应码。
        **_kwargs: 透传给统一响应结构的附加字段。

    Returns:
        统一格式的错误响应对象。
    """
    # 必须调用导入的 _api_error_response；调回 api_error 自身会无限递归
    return _api_error_response(message=msg, http_status=http_code, **_kwargs)


def file(file_path: str, file_name='', is_cors: bool = True):
    """以流式响应返回本地文件。

    Args:
        file_path: 本地文件绝对路径。
        file_name: 下载时展示的文件名，留空则取原文件名。
        is_cors: 是否暴露 Content-Disposition 响应头供跨域读取。

    Returns:
        文件不存在时返回失败响应，否则返回流式下载响应。
    """
    if not file_util.is_file(file_path):
        return error(msg='文件不存在')

    if not file_name:
        file_name = file_util.getFileName(file_path)

    file_name = quote(file_name)

    response = StreamingHttpResponse(content_type='application/octet-stream')
    response['Content-Disposition'] = f'attachment; filename="{file_name}"'
    if is_cors:
        response['Access-Control-Expose-Headers'] = 'Content-Disposition'
    response.streaming_content = file_util.file_iterator(file_path)

    return response


def stream_data(generator, file_name='', is_cors: bool = True):
    """以 SSE 内容类型返回流式数据响应。

    Args:
        generator: 无参可调用对象，调用后返回数据迭代器。
        file_name: 保留参数，当前不参与响应构造。
        is_cors: 是否暴露 Content-Disposition 响应头供跨域读取。

    Returns:
        文本事件流格式的流式响应对象。
    """
    response = StreamingHttpResponse(generator(), content_type='text/event-stream')
    if is_cors:
        response['Access-Control-Expose-Headers'] = 'Content-Disposition'
    return response
