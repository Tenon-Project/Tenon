"""对外访问 URL 的协议与来源校验工具。

本模块提供公共入口 URL 的安全校验：强制 HTTPS（本地测试来源除外），
并生成规范化的 origin 字符串供 OAuth 回调等场景使用。
"""

from __future__ import annotations

from ipaddress import ip_address
from urllib.parse import SplitResult


def require_public_url_scheme(parsed: SplitResult, *, field: str) -> None:
    """校验公共 URL 协议：默认仅允许 HTTPS，本地回环测试来源允许 HTTP。

    Args:
        parsed: 已解析的 URL 拆分结果，需包含 scheme 与 hostname。
        field: 出错时用于提示的错误字段名。

    Raises:
        ValueError: 协议不合法，或 HTTP 协议对应的主机不是回环地址。
    """
    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and _is_loopback_host(parsed.hostname):
        return
    raise ValueError(
        f"{field} must use HTTPS, or HTTP with a localhost/loopback test host"
    )


def normalized_origin(parsed: SplitResult) -> str:
    """返回按监听端口规范化后的公共 origin。

    Args:
        parsed: 已解析的 URL 拆分结果，需包含 hostname，可选 port。

    Returns:
        形如 ``scheme://host[:port]`` 的规范化 origin 字符串；
        80/443 默认端口会被省略。

    Raises:
        ValueError: 缺少主机名或端口非法。
    """
    hostname = parsed.hostname
    if not hostname:
        raise ValueError("public URL host is missing")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("public URL port is invalid") from exc
    host = f"[{hostname}]" if ":" in hostname else hostname
    suffix = f":{port}" if port is not None and (parsed.scheme, port) not in {
        ("http", 80),
        ("https", 443),
    } else ""
    return f"{parsed.scheme}://{host}{suffix}"


def _is_loopback_host(hostname: str | None) -> bool:
    """判断主机名是否为回环地址或保留的 ``.localhost`` 测试域名。

    Args:
        hostname: 待判断的主机名，可为 ``None``。

    Returns:
        当主机名为 ``localhost``、以 ``.localhost`` 结尾，
        或为 IP 回环地址时返回 ``True``。
    """
    if not hostname:
        return False
    # ``.localhost`` 是 RFC 6761 保留的回环顶级域。本地浏览器栈
    # 使用其下的唯一子域来隔离 Cookie 与 OAuth 状态；这里只接受
    # 该域本身，不接受 ``localhost.example.test`` 之类的近似域名。
    normalized = hostname.rstrip(".").lower()
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    try:
        return ip_address(hostname).is_loopback
    except ValueError:
        return False


__all__ = ["normalized_origin", "require_public_url_scheme"]
