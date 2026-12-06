import ipaddress
import json

from django.http import HttpRequest
from rest_framework.request import Request as DrfRequest


def _is_valid_ip(value: str) -> bool:
    """校验字符串是否为合法 IPv4/IPv6 地址，防止伪造 X-Forwarded-For。"""
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def RequestLoadJson(request) -> dict | list:
    """
    接收Json数据
    :param request: 请求体
    :return:
    """
    if isinstance(request, DrfRequest):
        if request.data in (None, ''):
            return {}
        return request.data
    return json.loads(request.body.decode("utf-8"))


def RequestLoadQuery(request) -> dict:
    """
    接收并返回已通过 DRF serializer 校验的查询参数。
    :param request: 请求体
    :return:
    """
    if isinstance(request, DrfRequest):
        return request.query_params
    return request.GET


def getClientIp(request):
    """
    获取当前直连对端 IP。

    ``X-Forwarded-For`` 是客户端可伪造的请求头，不能用于节点认证、
    安装向导的回环判定或限速。部署入口 Nginx 会覆盖它；应用层只信任
    WSGI/ASGI 服务实际收到的 ``REMOTE_ADDR``。
    :param request: 请求体
    :return: IP地址
    """
    ip = request.META.get('REMOTE_ADDR', '')
    return str(ip).strip() if _is_valid_ip(ip) else None


# snake_case 别名（Django / PEP 8 风格）
request_load_json = RequestLoadJson
request_load_query = RequestLoadQuery
get_client_ip = getClientIp
