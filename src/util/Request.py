import ipaddress
import json

from django.http import HttpRequest
from rest_framework.request import Request as DrfRequest


def _is_valid_ip(value: str) -> bool:
    """校验字符串是否为合法 IPv4/IPv6 地址，防止伪造 ``X-Forwarded-For``。

    Args:
        value: 待校验的 IP 地址字符串。

    Returns:
        合法 IP 地址返回 ``True``，否则返回 ``False``。
    """
    try:
        ipaddress.ip_address(value)
        return True
    except (ValueError, TypeError):
        return False


def RequestLoadJson(request) -> dict | list:
    """解析请求中的 JSON 载荷。

    Args:
        request: Django 或 DRF 请求对象。

    Returns:
        解析后的 JSON 字典或列表；DRF 空请求体返回空字典。
    """
    if isinstance(request, DrfRequest):
        if request.data in (None, ''):
            return {}
        return request.data
    return json.loads(request.body.decode("utf-8"))


def RequestLoadQuery(request) -> dict:
    """返回请求的查询参数映射。

    Args:
        request: Django 或 DRF 请求对象。

    Returns:
        DRF ``query_params`` 或 Django ``GET`` 参数字典。
    """
    if isinstance(request, DrfRequest):
        return request.query_params
    return request.GET


def getClientIp(request):
    """获取当前直连对端 IP 地址。

    ``X-Forwarded-For`` 可被客户端伪造，不能用于节点认证、安装向导回环判定
    或限速。部署入口 Nginx 会覆盖它；应用层仅信任 WSGI/ASGI 服务实际收到的
    ``REMOTE_ADDR``。

    Args:
        request: Django 或 DRF 请求对象。

    Returns:
        合法的客户端 IP 字符串；无效或缺失时返回 ``None``。
    """
    ip = request.META.get('REMOTE_ADDR', '')
    return str(ip).strip() if _is_valid_ip(ip) else None


# snake_case 别名（Django / PEP 8 风格）
request_load_json = RequestLoadJson
request_load_query = RequestLoadQuery
get_client_ip = getClientIp
