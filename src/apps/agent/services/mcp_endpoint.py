from ipaddress import ip_address, ip_network
from urllib.parse import urlsplit

from src.apps.core.validation.network_rules import SSRFBlockedError, resolve_outbound_url

_LOCAL_NETWORKS = tuple(ip_network(value) for value in (
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7", "127.0.0.0/8", "::1/128",
))


def _local(address: str) -> bool:
    ip = ip_address(address)
    return any(ip in network for network in _LOCAL_NETWORKS)


def validate_endpoint(value: str) -> str:
    try:
        parts = urlsplit(value)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        raise ValueError("MCP 服务地址无效") from None
    if (parts.scheme not in {"http", "https"} or not host or parts.username is not None
            or parts.password is not None or parts.fragment or port == 0 or "\\" in value
            or any(char.isspace() for char in value)):
        raise ValueError("MCP 服务地址无效")
    if parts.scheme == "http":
        try:
            local = _local(host)
        except ValueError:
            local = True
        if not local:
            raise ValueError("公网 MCP 服务地址必须使用 HTTPS")
    return value


def resolve_endpoint(value: str):
    try:
        validate_endpoint(value)
    except ValueError as error:
        raise SSRFBlockedError(str(error)) from error
    target = resolve_outbound_url(value)
    if target.scheme == "http" and not _local(target.address):
        raise SSRFBlockedError("HTTP 端点必须解析到本地或内网地址")
    return target
