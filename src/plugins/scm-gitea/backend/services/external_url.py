from __future__ import annotations

from ipaddress import ip_address
from urllib.parse import SplitResult


def require_public_url_scheme(parsed: SplitResult, *, field: str) -> None:
    """Allow HTTPS everywhere and HTTP only for an explicitly local test origin."""

    if parsed.scheme == "https":
        return
    if parsed.scheme == "http" and _is_loopback_host(parsed.hostname):
        return
    raise ValueError(
        f"{field} must use HTTPS, or HTTP with a localhost/loopback test host"
    )


def normalized_origin(parsed: SplitResult) -> str:
    """Return the canonical public origin for the configured listener port."""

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
    if not hostname:
        return False
    # ``.localhost`` is a reserved loopback domain (RFC 6761).  Local browser
    # stacks use a unique subdomain to isolate cookies and OAuth state; accept
    # only that domain, never look-alikes such as ``localhost.example.test``.
    normalized = hostname.rstrip(".").lower()
    if normalized == "localhost" or normalized.endswith(".localhost"):
        return True
    try:
        return ip_address(hostname).is_loopback
    except ValueError:
        return False


__all__ = ["normalized_origin", "require_public_url_scheme"]
