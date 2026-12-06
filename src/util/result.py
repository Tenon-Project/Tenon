from urllib.parse import quote

from django.http import StreamingHttpResponse

from src.util import file_util
from src.util.response_serializers import api_success, api_fail, api_error as _api_error_response, i18n_text


def success(data='', msg='success', http_code=200, **_kwargs):
    return api_success(data=data, message=msg, http_status=http_code, **_kwargs)


def error(msg='error', http_code=200, **_kwargs):
    return api_fail(message=msg, http_status=http_code, **_kwargs)


def api_error(msg='error', http_code=403, **_kwargs):
    # 必须调用导入的 _api_error_response；调回 api_error 自身会无限递归
    return _api_error_response(message=msg, http_status=http_code, **_kwargs)


def file(file_path: str, file_name='', is_cors: bool = True):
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
    response = StreamingHttpResponse(generator(), content_type='text/event-stream')
    if is_cors:
        response['Access-Control-Expose-Headers'] = 'Content-Disposition'
    return response
