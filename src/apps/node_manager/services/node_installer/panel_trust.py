"""面板信任材料解析：自签/私有 CA 证书加载与下载 CA 路径决策。"""
from __future__ import annotations

import os
from pathlib import Path
from urllib.parse import urlsplit

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding


def panel_trust_pem(website_url: str) -> str:
    """读取面板信任的 CA 证书 PEM（仅 https 站点）。

    Returns:
        拼接后的 PEM 证书串；非 https 或未配置信任文件时返回空串。

    Raises:
        ValueError: 信任文件含私钥或超过 256 KiB。
    """
    if urlsplit(website_url).scheme != "https":
        return ""
    explicit = os.environ.get("TENON_PANEL_CA_FILE", "").strip()
    path = Path(explicit or "/run/tenon-panel-trust/panel.pem")
    if not explicit and not path.exists():
        return ""
    with path.open("rb") as stream:
        raw = stream.read(262145)
    if len(raw) > 262144 or b"PRIVATE KEY" in raw:
        raise ValueError("面板信任文件须仅包含 PEM 公共证书，且不超过 256 KiB")
    certs = x509.load_pem_x509_certificates(raw)
    return "".join(cert.public_bytes(Encoding.PEM).decode("ascii") for cert in certs)


def download_ca(url: str, website_url: str, ca_path: str) -> str:
    """仅当下载 URL 与面板同主机且同为 https 时返回 CA 路径，否则返回空串。"""
    target = urlsplit(url)
    panel = urlsplit(website_url)
    if target.scheme == panel.scheme == "https" and target.hostname == panel.hostname:
        return ca_path
    return ""
