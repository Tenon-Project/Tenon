"""由可信反向代理终止的节点 mTLS 身份绑定校验。"""
from __future__ import annotations

import hmac
import ipaddress
import os
from urllib.parse import unquote

from cryptography import x509
from cryptography.hazmat.primitives import hashes


_VALID_MODES = frozenset({"disabled", "optional", "required"})
_MAX_CERT_HEADER_CHARS = 32 * 1024


def normalize_certificate_sha256(value: object) -> str:
    """将 SHA-256 证书指纹规范化为小写十六进制字符串。

    Args:
        value: 原始指纹字符串（允许冒号与首尾空白）。

    Returns:
        规范化后的 64 位小写十六进制字符串；为空时返回 ``""``。

    Raises:
        ValueError: 非空值不是合法的 64 位十六进制 SHA-256 指纹时抛出。
    """
    fingerprint = str(value or "").replace(":", "").strip().lower()
    if not fingerprint:
        return ""
    if len(fingerprint) != 64 or any(char not in "0123456789abcdef" for char in fingerprint):
        raise ValueError("节点客户端证书 SHA-256 指纹非法")
    return fingerprint


def _trusted_proxy(remote_addr: str, configured_cidrs: str) -> bool:
    """判断远端 IP 是否位于显式配置的可信反向代理 CIDR 内。

    Args:
        remote_addr: 请求元数据中的客户端 IP 地址。
        configured_cidrs: 环境变量配置的逗号分隔 CIDR 列表。

    Returns:
        ``remote_addr`` 匹配至少一个合法 CIDR 时返回 ``True``，否则返回 ``False``。
    """
    try:
        address = ipaddress.ip_address(str(remote_addr or "").strip())
    except ValueError:
        return False
    networks = []
    for raw_cidr in str(configured_cidrs or "").split(","):
        cidr = raw_cidr.strip()
        if not cidr:
            continue
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            return False
    return bool(networks) and any(address in network for network in networks)


def _certificate_fingerprint_from_proxy(request: object) -> tuple[str, str]:
    """从可信 Nginx 头解析已完成链验证的客户端证书并计算指纹。

    Args:
        request: 提供 ``META`` 映射的传入请求对象。

    Returns:
        ``(fingerprint_hex, error_message)`` 二元组；成功时错误为空，失败时指纹为空。
    """
    meta = request.META
    if not isinstance(meta, dict):
        return "", "请求元数据非法"
    trusted_cidrs = os.environ.get("NODE_MTLS_TRUSTED_PROXY_CIDRS", "")
    if not _trusted_proxy(str(meta.get("REMOTE_ADDR") or ""), trusted_cidrs):
        return "", "请求未来自可信 mTLS 反向代理"
    expected_proxy_secret = str(os.environ.get("NODE_MTLS_PROXY_SECRET") or "")
    actual_proxy_secret = str(meta.get("HTTP_X_NODE_MTLS_PROXY_SECRET") or "")
    if len(expected_proxy_secret) < 32:
        return "", "NODE_MTLS_PROXY_SECRET 未安全配置"
    if not hmac.compare_digest(actual_proxy_secret, expected_proxy_secret):
        return "", "mTLS 反向代理身份校验失败"
    if str(meta.get("HTTP_X_SSL_CLIENT_VERIFY") or "").strip() != "SUCCESS":
        return "", "反向代理未验证节点客户端证书"
    encoded_certificate = str(meta.get("HTTP_X_SSL_CLIENT_CERT") or "")
    if not encoded_certificate or len(encoded_certificate) > _MAX_CERT_HEADER_CHARS:
        return "", "节点客户端证书头缺失或超限"
    try:
        pem = unquote(encoded_certificate).encode("ascii")
        certificate = x509.load_pem_x509_certificate(pem)
    except (UnicodeEncodeError, ValueError) as exc:
        return "", f"节点客户端证书无法解析: {type(exc).__name__}"
    return certificate.fingerprint(hashes.SHA256()).hex(), ""


def verify_node_mtls_identity(request: object, node: object) -> tuple[bool, str]:
    """按 ``disabled``/``optional``/``required`` 策略校验节点证书绑定。

    Args:
        request: 传入的 HTTP/DRF 请求对象。
        node: 暴露 ``tls_client_cert_sha256`` 的节点对象。

    Returns:
        ``(is_valid, error_message)`` 二元组，描述校验结果。
    """
    mode = str(os.environ.get("NODE_MTLS_MODE") or "disabled").strip().lower()
    if mode not in _VALID_MODES:
        return False, "NODE_MTLS_MODE 配置非法"
    if mode == "disabled":
        return True, ""
    try:
        expected = normalize_certificate_sha256(
            node.tls_client_cert_sha256,
        )
    except ValueError as exc:
        return False, str(exc)
    if not expected:
        if mode == "optional":
            return True, ""
        return False, "节点未绑定客户端证书"
    actual, error = _certificate_fingerprint_from_proxy(request)
    if error:
        return False, error
    if not hmac.compare_digest(actual, expected):
        return False, "节点客户端证书与绑定指纹不匹配"
    return True, ""


__all__ = ["normalize_certificate_sha256", "verify_node_mtls_identity"]
